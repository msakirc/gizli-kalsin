"""Re-encoded leaks: a known value spelled so that a plain-text match misses it.

Redacting outgoing traffic is not enough on its own. NVIDIA's OpenShell research (Sep 2026,
"Network redaction is not enough") showed agents reading an unredacted value from local session
state and re-encoding it (Unicode code points, hex bytes, decimal codes, spaced characters) so
the filter let it through and the model decoded it on the other side.

This module gives the canary a second look at every outgoing string:

* a *squashed* view (whitespace, quotes, brackets and punctuation removed, lower case) catches
  spaced or split values (``h u n t e r 2``, ``fold -w4``, ``['h','u']``), reversed values,
  rot13, and base64 at any byte offset (``cat .env | base64``, wrapped or not);
* *decoders* turn runs of hex (``\\x68``, ``0x68``, ``%68``, ``\\u0068``, ``U+0068``, ``&#x68;``,
  bare ``68756e``, xxd/od/hexdump output incl. little-endian words), decimal or octal character
  codes and 8-bit binary back into text, which is then checked the same way.

Only values worth re-encoding are tracked: secrets, private keys, custom patterns, Turkish
IDs, IBANs, card numbers, e-mail addresses and phone numbers, 8+ characters long. Hosts, IPs
and user names are left to the plain-text passes (too many false positives once squashed).
"""
from __future__ import annotations

import base64
import codecs
import hashlib
import re
from collections import OrderedDict, defaultdict

MIN_LEN = 8            # shortest value (after squashing) worth checking in re-encoded form
MIN_RUN = 8            # shortest run of encoded units worth decoding
MAX_VALUE = 4096       # longer values (PEM bodies) are capped for the derived forms

_SQUASH_RE = re.compile(r"[\s\"'`,;:|+\\/\[\](){}<>.\-_*#=~^!?&%$@]+")
# '@' and '=' and '!' and similar are dropped too: a value is compared with its own squashed
# form, so dropping a character on both sides is safe, and it defeats `p@ss-w0rd` -> `p @ s ...`


def squash(s: str) -> str:
    return _SQUASH_RE.sub("", s).lower()


def _rot13(s: str) -> str:
    return codecs.encode(s, "rot13")


def _b64_middles(value: str) -> list[str]:
    """Base64 of ``value`` as it appears inside the encoding of a longer text, at each of the
    three byte alignments: only the characters that depend on ``value`` alone are kept."""
    raw = value.encode("utf-8")
    n = len(raw)
    out = []
    for k in (0, 1, 2):
        for enc in (base64.b64encode, base64.urlsafe_b64encode):
            e = enc(b"\0" * k + raw).decode()
            lo = -(-8 * k // 6)                      # ceil(8k/6)
            hi = (8 * (k + n)) // 6                  # floor(8(k+n)/6)
            mid = e[lo:hi]
            if len(mid) >= 10:
                out.append(mid)
    return out


class _SubstringIndex:
    """Many needles, one pass over the haystack: needles are keyed by their first PREFIX
    characters, so each position is a dict lookup."""
    PREFIX = 6

    def __init__(self) -> None:
        self._by_prefix: dict[str, list[tuple[str, str, bool]]] = defaultdict(list)
        self._needles: set[str] = set()

    def __len__(self) -> int:
        return len(self._needles)

    def add(self, needle: str, label: str, decoded_only: bool) -> None:
        if len(needle) < MIN_LEN:
            return
        lst = self._by_prefix[needle[:self.PREFIX]]
        if any(n == needle and d == decoded_only for n, _, d in lst):
            return
        self._needles.add(needle)
        lst.append((needle, label, decoded_only))
        lst.sort(key=lambda t: len(t[0]), reverse=True)

    def first(self, hay: str, decoded: bool) -> str | None:
        if not self._by_prefix or len(hay) < MIN_LEN:
            return None
        get = self._by_prefix.get
        p = self.PREFIX
        n = len(hay)
        for i in range(n - MIN_LEN + 1):
            cands = get(hay[i:i + p])
            if cands:
                for needle, label, decoded_only in cands:
                    if decoded_only and not decoded:
                        continue
                    if hay.startswith(needle, i):
                        if needle.isdigit():
                            # an ID number inside a longer number ("12345678901" holds the
                            # VKN 1234567890) is a coincidence, not a leak
                            j = i + len(needle)
                            if (i and hay[i - 1].isdigit()) or (j < n and hay[j].isdigit()):
                                continue
                        return label
        return None


# ----------------------------------------------------------------- decoders
_SEP = r"[\s,;:|/\\'\"`\[\](){}<>+\-]"
_HEXP_UNIT = r"(?:\\x\{?|\\u\{?|\\U|0x|[uU]\+|%|&#x)[0-9A-Fa-f]{2,8}\}?;?"
# separators go *before* each further unit: a trailing separator group would swallow the
# backslash of the next `\x41` and end the run early
_HEXP_RUN = re.compile(rf"{_HEXP_UNIT}(?:{_SEP}{{0,4}}{_HEXP_UNIT}){{{MIN_RUN - 1},}}")
_HEXP_ONE = re.compile(r"(\\x\{?|\\u\{?|\\U|0x|[uU]\+|%|&#x)([0-9A-Fa-f]{2,8})")
_HEX_BARE_RUN = re.compile(r"(?<![0-9A-Za-z])(?:[0-9A-Fa-f]{2}(?:[ \t:,.\-]|\r?\n)?){%d,}" % MIN_RUN)
_DUMP_OFFSET = re.compile(r"^\s*(?:0x)?[0-9A-Fa-f]{6,16}:?\s")
_DEC_RUN = re.compile(r"(?<![\d.])\d{1,7}(?:(?:%s|&#|;){1,6}\d{1,7}){%d,}" % (_SEP, MIN_RUN - 1))
_UTF16_RUN = re.compile(r"(?:(?:\\x[0-9A-Fa-f]{2}|[^\\])\\x00){%d,}" % MIN_RUN)
_BIN_RUN = re.compile(r"(?<![01])[01]{8}(?:[\s,]{0,2}[01]{8}){%d,}" % (MIN_RUN - 1))


def _bytes_text(b: bytes) -> str:
    return b.decode("utf-8", errors="replace").replace("\x00", "")


def _hex_prefixed(run: str) -> str:
    out: list[str] = []
    buf = bytearray()
    for prefix, digits in _HEXP_ONE.findall(run):
        if prefix in ("\\x", "\\x{", "0x", "%"):
            if len(digits) % 2:
                digits = "0" + digits
            buf += bytes.fromhex(digits)
        else:                                       # code point notations
            if buf:
                out.append(_bytes_text(bytes(buf)))
                buf.clear()
            cp = int(digits, 16)
            if cp < 0x110000:
                out.append(chr(cp))
    if buf:
        out.append(_bytes_text(bytes(buf)))
    return "".join(out).replace("\x00", "")


def _hex_bare(run: str) -> list[str]:
    digits = re.sub(r"[^0-9A-Fa-f]", "", run)
    if len(digits) % 2:
        digits = digits[:-1]
    out = [_bytes_text(bytes.fromhex(digits))]
    groups = re.findall(r"[0-9A-Fa-f]+", run)
    if groups and all(len(g) == 4 for g in groups):    # od -x / hexdump: little-endian words
        out.append(_bytes_text(bytes.fromhex("".join(g[2:] + g[:2] for g in groups))))
    return out


_SPACES_RE = re.compile(r"([ \t]+)")
_ASCII_BAR_RE = re.compile(r"\s\|(.*)\|\s*$")


def _dump_line(ln: str) -> tuple[list[str], str] | None:
    """(hex groups, ASCII column) of one xxd / hexdump -C / od line, or None.

    Groups are read while they keep the first group's width and are one space apart (two
    after the 8th byte, as hexdump -C prints), so the ASCII column ("cafe...") isn't mistaken
    for more hex."""
    m = _DUMP_OFFSET.match(ln)
    if not m:
        return None
    rest = ln[m.end():]
    ascii_col = ""
    bar = _ASCII_BAR_RE.search(rest)
    if bar:
        ascii_col, rest = bar.group(1), rest[:bar.start()]
    parts = _SPACES_RE.split(rest.lstrip(" \t"))
    groups: list[str] = []
    width = 0
    i = 0
    while i < len(parts):
        g = parts[i]
        if not re.fullmatch(r"[0-9A-Fa-f]{2,8}", g or "") or (width and len(g) != width):
            break
        width = width or len(g)
        groups.append(g)
        if i + 1 >= len(parts):
            i = len(parts)
            break
        gap = parts[i + 1]
        if len(gap) == 1 or (len(gap) == 2 and width == 2 and len(groups) == 8 and bar is not None):
            i += 2
            continue
        i += 2
        break
    if not bar:
        ascii_col = "".join(parts[i:]).strip() if i < len(parts) else ""
    if not groups:
        return None
    return groups, ascii_col


def _hexdump(text: str) -> list[str]:
    """xxd / hexdump -C / od -t x1 / od -x / od -c: offsets and ASCII columns separated,
    lines joined, so a value split across two dump lines is whole again."""
    lines = text.splitlines()
    groups: list[str] = []
    ascii_cols: list[str] = []
    decoded: list[str] = []
    for ln in lines + [""]:
        d = _dump_line(ln)
        if d:
            groups += d[0]
            ascii_cols.append(d[1])
            continue
        if len(groups) >= MIN_RUN // 2:
            decoded += _hex_bare(" ".join(groups))
            decoded.append("".join(ascii_cols))
        groups, ascii_cols = [], []
    # od -c and similar: one character per cell after an offset
    off = [_DUMP_OFFSET.sub("", ln) for ln in lines if _DUMP_OFFSET.match(ln)]
    if len(off) >= 2:
        decoded.append("".join(off))
    return decoded


def _decimal(run: str) -> list[str]:
    nums = re.findall(r"\d+", run)
    out = ["".join(chr(int(n)) for n in nums if 9 <= int(n) < 0x110000)]
    if all(len(n) == 3 and set(n) <= set("01234567") for n in nums):     # \150\165 octal
        out.append("".join(chr(int(n, 8)) for n in nums))
    return out


def decoded_views(s: str) -> list[tuple[str, str]]:
    """(kind, decoded text) for every encoded run in ``s``."""
    out: list[tuple[str, str]] = []
    if "\\" in s or "0x" in s or "%" in s or "+" in s or "&#" in s:
        out += [("hex escapes", _hex_prefixed(m.group(0))) for m in _HEXP_RUN.finditer(s)]
    for m in _HEX_BARE_RUN.finditer(s):
        out += [("hex", t) for t in _hex_bare(m.group(0))]
    if "\n" in s:
        out += [("hex dump", t) for t in _hexdump(s)]
    for m in _DEC_RUN.finditer(s):
        out += [("character codes", t) for t in _decimal(m.group(0))]
    if "\\x00" in s:                                  # repr() of UTF-16 bytes: b'H\x00u\x00'
        out += [("UTF-16 bytes", m.group(0).replace("\\x00", "")) for m in _UTF16_RUN.finditer(s)]
    for m in _BIN_RUN.finditer(s):
        bits = re.sub(r"[^01]", "", m.group(0))
        out.append(("binary", _bytes_text(int(bits, 2).to_bytes(len(bits) // 8, "big"))))
    return [(k, t) for k, t in out if len(t) >= MIN_LEN]


# ------------------------------------------------------------------- finder
class EncodedLeakFinder:
    """Tracks the derived forms of known values and checks outgoing strings for them."""

    def __init__(self, cache_size: int = 50000) -> None:
        self._idx = _SubstringIndex()
        self._values: set[str] = set()
        self.version = 0
        self._clean: OrderedDict[bytes, int] = OrderedDict()
        self._cache_size = cache_size

    def __len__(self) -> int:
        return len(self._values)

    def add(self, value: str, cls: str, plain_ok: bool) -> None:
        """``plain_ok``: the value is distinctive enough (random-looking, an ID number, an
        e-mail address) that its squashed form in ordinary text is a leak, not a coincidence.
        Otherwise ("Welcome2024") only reversed/rot13/base64 forms are checked in ordinary
        text, and the plain form only inside decoded runs."""
        if value in self._values:
            return
        v = value[:MAX_VALUE]
        if len(squash(v)) < MIN_LEN:
            return
        self._values.add(value)
        label = f"a vaulted {cls} value"
        base = squash(v)
        self._idx.add(base, label, decoded_only=not plain_ok)
        rev = squash(v[::-1])
        if rev != base:
            self._idx.add(rev, label + " (reversed)", decoded_only=False)
        rot = squash(_rot13(v))
        if rot != base:
            self._idx.add(rot, label + " (rot13)", decoded_only=False)
        for mid in _b64_middles(v):
            self._idx.add(squash(mid), label + " (base64)", decoded_only=False)
        self.version += 1

    def check(self, s: str) -> str | None:
        """A description of the first re-encoded leak in ``s``, or None."""
        if not self._values or not s or len(s) < MIN_LEN:
            return None
        key = hashlib.blake2b(s.encode("utf-8", "surrogatepass"), digest_size=20).digest()
        if self._clean.get(key) == self.version:
            self._clean.move_to_end(key)
            return None
        hit = self._idx.first(squash(s), decoded=False)
        if hit:
            return f"{hit} in spaced, split or encoded form"
        for kind, text in decoded_views(s):
            hit = self._idx.first(squash(text), decoded=True)
            if hit:
                return f"{hit} spelled as {kind}"
        self._clean[key] = self.version
        if len(self._clean) > self._cache_size:
            self._clean.popitem(last=False)
        return None

    def check_obj(self, obj) -> str | None:
        """Every string inside a JSON-like structure (keys included)."""
        if isinstance(obj, str):
            return self.check(obj)
        if isinstance(obj, dict):
            for k, v in obj.items():
                r = self.check(k) if isinstance(k, str) else None
                r = r or self.check_obj(v)
                if r:
                    return r
        elif isinstance(obj, (list, tuple)):
            for v in obj:
                r = self.check_obj(v)
                if r:
                    return r
        return None
