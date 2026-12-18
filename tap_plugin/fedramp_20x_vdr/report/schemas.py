"""FedRAMP's VDR document schemas, vendored and validated offline (`req-fedramp-20x-vdr-schemas`).

The four files in `data/fedramp/` are FedRAMP's own, byte for byte; `SOURCES.json` records where each came from and its
SHA-256, and a test pins the bytes to it. Every `$ref` resolves from those copies by `$id`, never over the network.

`format` is checked for `date-time` and `uri` with checkers built here from the standard library. jsonschema's own
`date-time` check depends on an optional package and passes every string without it, which would let a malformed
timestamp through a validation that reports success.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from functools import cache
from importlib import resources
from typing import Any
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from .screen import screen_document

#: The three report kinds and the vendored file each validates against.
KIND_FILES: dict[str, str] = {
    "vdt": "fedramp-vulnerability-detail-report-schema-2026-06-24.json",
    "avi": "fedramp-accepted-vulnerability-info-schema-2026-06-24.json",
    "mrh": "fedramp-historical-ver-activity-schema-2026-06-24.json",
}
COMMON_FILE = "fedramp-common-definitions-schema-2026-06-24.json"

#: Every vendored file each kind has ever been written against, newest last (`req-fedramp-20x-vdr-report-read-2`).
#: A kept report is read only against the file its recorded `$id` and `$schemaVersion` name, so when FedRAMP publishes
#: a new schema the old file stays vendored and stays listed here, and every report kept under it stays readable.
READ_FILES: dict[str, tuple[str, ...]] = {kind: (name,) for kind, name in KIND_FILES.items()}
_DATA = "data/fedramp"

# RFC 3339 date-time: a date, a "T", a time, and an explicit offset or Z. fromisoformat alone also accepts a naive time.
_RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$")


def _read(name: str) -> bytes:
    return resources.files("tap_plugin.fedramp_20x_vdr").joinpath(_DATA, name).read_bytes()


def sources() -> dict[str, dict[str, str]]:
    """The recorded source URL, `$id`, `$schemaVersion` and SHA-256 of each vendored file."""
    return json.loads(_read("SOURCES.json"))["files"]


def schema(kind: str) -> dict[str, Any]:
    """The parsed document schema for `vdt`, `avi` or `mrh`."""
    return json.loads(_read(KIND_FILES[kind]))


def schema_identity(kind: str) -> tuple[str, str]:
    """The `$id` and `$schemaVersion` a report of this kind records (`req-fedramp-20x-vdr-schemas-1`)."""
    return schema_file_identity(KIND_FILES[kind])


def schema_file_identity(name: str) -> tuple[str, str]:
    """The `$id` and `$schemaVersion` of one vendored document schema file."""
    s = json.loads(_read(name))
    return s["$id"], s["$schemaVersion"]


def _is_date_time(value: object) -> bool:
    if not isinstance(value, str) or not _RFC3339.match(value):
        return False
    try:
        datetime.fromisoformat(value.replace("z", "Z").replace("t", "T").replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def _is_uri(value: object) -> bool:
    if not isinstance(value, str) or any(c.isspace() for c in value):
        return False
    try:
        parts = urlsplit(value)
    except ValueError:  # malformed authority such as "http://[": invalid, reported as a schema error
        return False
    return bool(parts.scheme) and bool(parts.netloc or parts.path)


def format_checker() -> FormatChecker:
    """A checker that really checks `date-time` and `uri` (`req-fedramp-20x-vdr-schemas-3`)."""
    checker = FormatChecker(formats=())
    checker.checks("date-time")(_is_date_time)
    checker.checks("uri")(_is_uri)
    return checker


@cache
def _registry() -> Registry:
    resources_ = []
    for name in sorted({*(n for names in READ_FILES.values() for n in names), COMMON_FILE}):
        contents = json.loads(_read(name))
        resources_.append((contents["$id"], Resource.from_contents(contents, default_specification=DRAFT202012)))
    return Registry().with_resources(resources_)


class SchemaRejected(ValueError):
    """A document failed its FedRAMP schema; nothing may be kept (`req-fedramp-20x-vdr-report-action-4`)."""

    def __init__(self, errors: dict[str, list[str]]) -> None:
        self.errors = errors
        lines = [f"{schema(kind)['$id'] if kind in KIND_FILES else kind} {e}" for kind, errs in errors.items() for e in errs]
        super().__init__("document failed its FedRAMP schema: " + "; ".join(lines))


def checked(documents: dict[str, dict[str, Any]]) -> dict[str, tuple[str, str]]:
    """Validate and screen every document; return each kind's `($id, $schemaVersion)` to record.

    The one gate a run passes before keeping anything: all three documents present, valid and screened, or none
    kept. Raises `SchemaRejected` or `ScreenRejected`.
    """
    missing, extra = set(KIND_FILES) - set(documents), set(documents) - set(KIND_FILES)
    if missing or extra:
        raise SchemaRejected({k: ["document missing" if k in missing else "unknown document kind"] for k in sorted(missing | extra)})
    # Screen first, so no screened text can reach a schema error message (VER-RPT-NID).
    for kind, doc in documents.items():
        screen_document(kind, doc)  # raises ScreenRejected, whoever built the document
    errors = {kind: errs for kind, doc in documents.items() if (errs := validate(kind, doc))}
    if errors:
        raise SchemaRejected(errors)
    return {kind: schema_identity(kind) for kind in documents}


def validate(kind: str, document: dict[str, Any]) -> list[str]:
    """Every schema error in `document`, as `<JSON pointer>: fails <keyword> (<schema value>)`; empty when valid.

    The message is built from the schema side only. jsonschema's own message quotes the offending value, which could
    be exactly the text the screen exists to keep out of logs.
    """
    return validate_file(KIND_FILES[kind], document)


def validate_file(name: str, document: dict[str, Any]) -> list[str]:
    """`validate` against one vendored document schema file, named by its file name in `data/fedramp/`."""
    validator = Draft202012Validator(json.loads(_read(name)), registry=_registry(), format_checker=format_checker())
    errors = sorted(validator.iter_errors(document), key=lambda e: list(e.absolute_path))
    return [
        f"/{'/'.join(str(p) for p in e.absolute_path)}: fails {e.validator} ({json.dumps(e.validator_value)[:120]})"
        for e in errors
    ]
