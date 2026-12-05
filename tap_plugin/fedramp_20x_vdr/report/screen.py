"""The exploit-enabling text screen (VER-RPT-NID, `req-fedramp-20x-vdr-mapping-11`).

Every text a report carries passes `screen` before it is written. A match fails the run, naming the field and the
pattern and never the text, so the provider fixes it at its source. The screen catches the common exploit-enabling
shapes; it cannot judge prose.
"""

from __future__ import annotations

import re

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
