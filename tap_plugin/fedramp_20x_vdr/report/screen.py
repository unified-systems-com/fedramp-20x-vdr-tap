"""The exploit-enabling text screen (VER-RPT-NID, `req-fedramp-20x-vdr-mapping-11`).

Every text a report carries passes `scrub` before it is written. Each match is cut out and replaced in the document
by a visible marker, `[removed: <pattern>]`, and recorded as a `Removal` that keeps the removed text verbatim with
the exposure, field and pattern. The action writes each removal to TAP's own run report, never to a FedRAMP
document, so the run does not fail on a match and the cut can be reviewed later (George, Q19 option b and Q21
a(i), b verbatim, c marker, 2026-12-11). `screen_document` stays the last gate on a built document: a text that
reaches it unscrubbed was changed after the builder, and fails the run. The screen catches the common
exploit-enabling shapes; it cannot judge prose.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

#: Pattern name -> expression. Ordered so the most specific name is reported first.
PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("url", re.compile(r"\b[a-z][a-z0-9+.-]*://\S+", re.IGNORECASE)),
    # A URL without a scheme: "www." anything, or a dotted name ending in letters followed by a path.
    ("url", re.compile(r"\bwww\.[a-z0-9-]+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}/\S*", re.IGNORECASE)),
    ("email", re.compile(r"\b[\w.+-]+@[\w-]+(\.[\w-]+)+\b")),
    ("ipv4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    # Full eight-group form, or any form with "::". A clock time ("12:00:00") is neither.
    (
        "ipv6",
        re.compile(
            r"(?<![\w:])(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:)*:(?::?[0-9a-f]{1,4})+)(?![\w:])",
            re.IGNORECASE,
        ),
    ),
    # A host with a port: a dotted name ("db.internal:5432") or a single label starting with a letter ("db:5432",
    # "redis01:6379"). A clock time ("12:00") starts with a digit and does not match.
    ("host_port", re.compile(r"(?<![\w.:-])[a-z][a-z0-9-]*(?:\.[a-z0-9-]+)*:\d{2,5}\b", re.IGNORECASE)),
    ("windows_path", re.compile(r"\b[a-z]:\\", re.IGNORECASE)),
    # A UNC share (\\server\share), or a device or extended-length path (\\?\UNC\..., \\.\pipe\...).
    ("windows_path", re.compile(r"\\\\[\w.$-]+\\[\w.$-]+|\\\\[?.]\\")),
    # A forward-slash network share ("//fileserver/share"); a URL's "://" is excluded by the look-behind.
    ("windows_path", re.compile(r"(?<![:\w/])//[\w.$-]+/[\w.$-]+")),
    ("unix_path", re.compile(r"(?:^|[\s(\"'=])(?:~|\.{1,2})?/[\w.-]+/[\w./-]*")),
)


def screen(text: str) -> str | None:
    """The name of the first pattern `text` matches, or None when it is clean."""
    for name, pattern in PATTERNS:
        if pattern.search(text):
            return name
    return None


def marker(pattern: str) -> str:
    """The visible mark left in a document where the screen cut a `pattern` match (Q21 c)."""
    return f"[removed: {pattern}]"


@dataclass(frozen=True)
class Removal:
    """One cut the screen made: the exposure's tracking id, the field, the pattern, and the text removed, verbatim.

    It goes to TAP's run report only, never into a FedRAMP document (Q21 a(i), b).
    """

    tracking_id: str
    field: str
    pattern: str
    removed: str


def _token(text: str, start: int, end: int) -> tuple[int, int]:
    """`(start, -end)` of the whitespace-delimited token(s) holding text[start:end], so a cut takes a whole path or
    `host:port`, never a prefix that leaves the rest of it behind."""
    while start < end and text[start].isspace():
        start += 1
    while start > 0 and not text[start - 1].isspace():
        start -= 1
    while end < len(text) and not text[end].isspace():
        end += 1
    return start, -end


def scrub(tracking_id: str, field: str, text: str, removals: list[Removal]) -> str:
    """`text` with every screen match replaced by its marker; each cut is appended to `removals`.

    Every pattern is matched against the original text, so one pattern's cut never leaves a remnant another reads.
    Overlapping matches are merged into one cut, named by the pattern whose match starts first and is longest
    there (`PATTERNS` order breaks a tie), and its whole span is recorded verbatim.
    """
    spans = sorted(
        (*_token(text, m.start(), m.end()), rank, name)
        for rank, (name, pattern) in enumerate(PATTERNS)
        for m in pattern.finditer(text)
    )
    out: list[str] = []
    pos = 0
    cut_end = -1
    current: list[Any] | None = None
    for start, neg_end, _rank, name in spans:
        end = -neg_end
        if current is not None and start < cut_end:
            cut_end = max(cut_end, end)  # overlaps the open cut: widen it
            current[1] = cut_end
            continue
        if current is not None:
            out.append(text[pos : current[0]] + marker(current[2]))
            removals.append(Removal(tracking_id, field, current[2], text[current[0] : current[1]]))
            pos = current[1]
        current, cut_end = [start, end, name], end
    if current is not None:
        out.append(text[pos : current[0]] + marker(current[2]))
        removals.append(Removal(tracking_id, field, current[2], text[current[0] : current[1]]))
        pos = current[1]
    out.append(text[pos:])
    return "".join(out)


class ScreenRejected(ValueError):
    """A report text matched the screen. The message names the record, field and pattern, never the text."""

    def __init__(self, tracking_id: str, field: str, pattern: str) -> None:
        self.tracking_id, self.field, self.pattern = tracking_id, field, pattern
        super().__init__(f"{tracking_id}: {field} holds a {pattern}; fix the text at its source (VER-RPT-NID)")


#: The one location whose value is a URI by schema and configured by the operator, not taken from findings: the
#: document's top-level `certificationPackageOverviewUri`. Exempt by path, so the same key elsewhere is screened.
URI_PATH = ("certificationPackageOverviewUri",)
_TRACKING = re.compile(r"^vdr-exposure:[0-9a-f]{64}$")


def screen_document(kind: str, document: object) -> None:
    """Screen every string in a built document, so text changed after the builder cannot pass the gate.

    Raises `ScreenRejected` naming the record's tracking id (or the document kind) and the JSON pointer.
    """

    def walk(node: object, path: list[str], tracking: str) -> None:
        if isinstance(node, dict):
            candidate = node.get("providerTrackingId")
            # Name a record by its id only when the id has the builder's shape, so a rejection never echoes text.
            if isinstance(candidate, str) and _TRACKING.match(candidate):
                tracking = candidate
            for n, (key, value) in enumerate(node.items()):
                # A property name is text too; a dirty one is reported by position, never by name.
                if screen(str(key)) is not None:
                    require_clean(tracking, "/" + "/".join([*path, f"<property {n}>"]), str(key))
                if (*path, str(key)) == URI_PATH and isinstance(value, str):
                    continue  # the operator's URI string; validation checks it is a URI
                walk(value, [*path, str(key)], tracking)
        elif isinstance(node, list):
            for i, value in enumerate(node):
                walk(value, [*path, str(i)], tracking)
        elif isinstance(node, str):
            require_clean(tracking, "/" + "/".join(path), node)

    walk(document, [], kind)


def require_clean(tracking_id: str, field: str, text: str) -> str:
    """Return `text` when clean; raise `ScreenRejected` otherwise."""
    hit = screen(text)
    if hit is not None:
        raise ScreenRejected(tracking_id, field, hit)
    return text
