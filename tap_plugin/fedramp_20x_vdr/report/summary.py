"""Reading one kept VDR report back and summarizing it (`req-fedramp-20x-vdr-report-read`).

The report pages show what was issued, so they read the kept file, not the grid as it stands now. `load` reads the
`vdr_report` node, its one `tap_file` and the bytes through the file store's gateway, and refuses rather than guesses:
a kind the plugin does not have, a schema identity it never wrote, no file or two, a digest or size that disagrees, a
media type that is not JSON, bytes that do not parse, or a document without its kind's record arrays. Each refusal is a
`ReportUnreadable` whose message names the reason and never quotes a value from the document.

The bytes are not re-validated against the schema on read (George, Q255 a, amending Q249b): the action validated these
exact bytes before keeping them (`report.schemas.checked`), and the store hands back only bytes whose digest and size
match the `tap_file` node, whose digest matches the `FILE_CONTENTS` edge the run wrote.

Everything after `load` is a pure function of the parsed document. A field the document leaves out is "not stated"
(`None` in a row), never `false` or `0`: FedRAMP's schemas omit `currentRating`, `isInternetReachable` and the like
when the provider has nothing to say, and the page must show that differently from a stated "no".
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from ..models.vdr_report import KINDS
from .schemas import READ_FILES, schema_file_identity

FILE_CONTENTS = "FILE_CONTENTS"
MEDIA_TYPE = "application/json"

#: FedRAMP's own name for each kind, as the pages title them.
KIND_LABELS: dict[str, str] = {
    "vdt": "Vulnerability Detail Report (VER-RPT-VDT)",
    "avi": "Accepted Vulnerability Info (VER-RPT-AVI)",
    "mrh": "Historical VER Activity (VER-TFR-MRH)",
}
KIND_CODES: dict[str, str] = {"vdt": "VER-RPT-VDT", "avi": "VER-RPT-AVI", "mrh": "VER-TFR-MRH"}

#: The shared vocabulary of the plugin's pages (agreed with the method pages, 2026-12-18).
NOT_STATED = "not stated"
NOT_RATED = "not rated"
ACTIVE = "Active"
#: FedRAMP's `finalDisposition` enum, in the order the pages list it, after "Active".
DISPOSITIONS = ("Remediated", "Fully Mitigated", "Partially Mitigated", "False Positive")
RATINGS = tuple(f"N{n}" for n in range(6))


class ReportUnreadable(Exception):
    """The report cannot be shown as it was issued; `reason` is a stable code, the message a sentence."""

    def __init__(self, reason: str, message: str) -> None:
        self.reason = reason
        super().__init__(message)


@dataclass(frozen=True)
class Loaded:
    """One kept report, read and checked: its node, its file's id, and the parsed document."""

    report: Any
    file_id: str
    document: dict[str, Any]

    @property
    def kind(self) -> str:
        return str(self.report.kind)


def report_node(report_id: str, *, db_alias: str) -> Any:
    """The live `vdr_report` with this id, or `ReportUnreadable("not_found")`."""
    import uuid

    from tap_grid.gryphon import read_scope

    from ..models.vdr_report import Fedramp20xVdrReport

    try:
        uuid.UUID(str(report_id))
    except ValueError:
        raise ReportUnreadable("bad_id", "The report id is not a UUID.") from None
    row = (
        read_scope.node_relation(read_scope.DEFAULT_SCOPE, Fedramp20xVdrReport, db_alias=db_alias)
        .filter(entity_id=report_id)
        .first()
    )
    if row is None:
        raise ReportUnreadable("not_found", "No kept VDR report has this id.")
    return row


def check_identity(report: Any) -> str:
    """The vendored schema file the report's recorded identity names, or a refusal.

    A report is read only against a schema the plugin has written reports with: its `kind` must be one of `KINDS`,
    and its `(schema_id, schema_version)` one of that kind's files in `READ_FILES` (`req-fedramp-20x-vdr-report-read-2`).
    """
    kind = str(report.kind)
    if kind not in KINDS:
        raise ReportUnreadable("unknown_kind", "The report's kind is not one this plugin reads.")
    for name in READ_FILES[kind]:
        if schema_file_identity(name) == (report.schema_id, report.schema_version):
            return name
    raise ReportUnreadable(
        "unknown_schema",
        f"The report records schema {report.schema_id} version {report.schema_version}, which this plugin does not read.",
    )


def file_of(report: Any, *, db_alias: str) -> tuple[Any, str]:
    """`(tap_file row, FILE_CONTENTS sha256)` for the report's one file, or a refusal."""
    from tap_files.models import TapFile
    from tap_grid.gryphon import read_scope

    edges = list(
        read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias=db_alias)
        .filter(edge_type=FILE_CONTENTS, to_entity_id=report.entity_id)
        .values_list("from_entity_id", "properties")
    )
    if not edges:
        raise ReportUnreadable("no_file", "No file is joined to this report.")
    if len(edges) > 1:
        raise ReportUnreadable("several_files", f"{len(edges)} files are joined to this report; it names one.")
    file_id, properties = edges[0]
    row = (
        read_scope.node_relation(read_scope.DEFAULT_SCOPE, TapFile, db_alias=db_alias).filter(entity_id=file_id).first()
    )
    if row is None:
        raise ReportUnreadable("no_file", "The file joined to this report is not on the grid.")
    edge_sha = (properties or {}).get("sha256")
    if not edge_sha or edge_sha != row.sha256:
        raise ReportUnreadable("digest", "The file's digest differs from the one recorded when the report was kept.")
    if row.media_type != MEDIA_TYPE:
        raise ReportUnreadable("media_type", "The report's file is not recorded as JSON.")
    return row, edge_sha


def read_bytes(file_row: Any) -> bytes:
    """The bytes of the version the `tap_file` records, verified by the store against its digest and size."""
    from tap_files.holding import identifier_for
    from tap_files.services import open_file
    from tap_files.services.contract import FileIntegrityError, StoredFileNotFound

    try:
        opened = open_file(
            identifier_for(file_row.entity_id),
            file_row.file_version,
            expected_digest=file_row.sha256,
            expected_size=file_row.size_bytes,
        )
    except StoredFileNotFound:
        raise ReportUnreadable("no_bytes", "The file store holds no bytes for this report's file.") from None
    except FileIntegrityError:
        raise ReportUnreadable("digest", "The stored bytes differ from the file's recorded digest or size.") from None
    try:
        return opened.stream.read()
    finally:
        opened.close()


#: The record arrays each kind's document carries at its top level (the FedRAMP schemas require them).
RECORD_ARRAYS: dict[str, tuple[str, ...]] = {
    "vdt": ("vulnerabilities",),
    "avi": ("acceptedVulnerabilities",),
    "mrh": ("activeVulnerabilities", "acceptedVulnerabilities"),
}


def parse(kind: str, body: bytes) -> dict[str, Any]:
    """The parsed document, or a refusal: bytes that are not a JSON object, or lack the kind's record arrays.

    Not re-validated against the schema (Q255 a): `load` calls this only on bytes the store verified against the digest
    and size recorded when the run, which validated them, kept them. The shape check is what the projections read.
    """
    try:
        document = json.loads(body)
    except UnicodeDecodeError, ValueError:
        raise ReportUnreadable("not_json", "The report's file does not parse as JSON.") from None
    if not isinstance(document, dict):
        raise ReportUnreadable("not_json", "The report's file is not a JSON object.")
    missing = [name for name in RECORD_ARRAYS[kind] if not isinstance(document.get(name), list)]
    if missing:
        raise ReportUnreadable("shape", f"The document has no {' or '.join(missing)} array.")
    return document


@contextmanager
def shaped() -> Iterator[None]:
    """Turn a record that is not shaped as its schema says into a stated refusal, never a raw error.

    The read trusts the write gate (Q255 a), and the report action is the only writer of a report's file. A file that
    reaches a page by any other path and holds a malformed record is refused here, by name, when it is projected.
    """
    try:
        yield
    except KeyError, TypeError, AttributeError, IndexError:
        raise ReportUnreadable(
            "shape",
            "A record in the document is not shaped as its FedRAMP schema says; it was not written by the report action.",
        ) from None


def load(report_id: str, *, db_alias: str, kind: str | None = None) -> Loaded:
    """Read and check one kept report (`req-fedramp-20x-vdr-report-read`).

    With `kind`, a report of another kind is refused with the name of its own kind, so a page can link to the right one.
    """
    report = report_node(report_id, db_alias=db_alias)
    if kind is not None and str(report.kind) != kind:
        raise ReportUnreadable("other_kind", f"This report is a {KIND_CODES.get(str(report.kind), 'different kind')}.")
    check_identity(report)
    file_row, _sha = file_of(report, db_alias=db_alias)
    document = parse(str(report.kind), read_bytes(file_row))
    return Loaded(report=report, file_id=str(file_row.entity_id), document=document)


# -- the document, as records ------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Record:
    """One vulnerability record: `side` is `active` or `accepted`; `rationale` is the AVI acceptance rationale."""

    side: str
    detail: dict[str, Any]
    rationale: str | None = None


def records(kind: str, document: dict[str, Any]) -> Iterator[Record]:
    """Every record of the document, in document order."""
    if kind == "vdt":
        for detail in document["vulnerabilities"]:
            yield Record("active", detail)
    elif kind == "avi":
        for item in document["acceptedVulnerabilities"]:
            yield Record("accepted", item["vulnerabilityDetail"], item["acceptanceRationale"])
    elif kind == "mrh":
        for detail in document["activeVulnerabilities"]:
            yield Record("active", detail)
        for item in document["acceptedVulnerabilities"]:
            yield Record("accepted", item["vulnerabilityDetail"], item["acceptanceRationale"])
    else:  # check_identity refuses this before any document is read
        raise ReportUnreadable("unknown_kind", "The report's kind is not one this plugin reads.")


def rating(detail: dict[str, Any]) -> str:
    value = detail.get("currentRating")
    return NOT_RATED if value is None else f"N{value}"


def disposition(detail: dict[str, Any]) -> str:
    return str(detail.get("finalDisposition") or ACTIVE)


def _flag(value: Any, yes: str, no: str) -> str | None:
    if value is None:
        return None
    return yes if value else no


def overdue(detail: dict[str, Any]) -> str | None:
    status = detail.get("overdueStatus")
    return None if status is None else _flag(status.get("isOverdue"), "overdue", "not overdue")


def row(rec: Record) -> dict[str, Any]:
    """One table row: name first, state second, at most six shown columns (the rest feed links and filters)."""
    d = rec.detail
    return {
        "tracking_id": d["providerTrackingId"],
        "side": rec.side,
        "description": d["vulnerabilityDescription"],
        "rating": rating(d),
        "overdue": overdue(d),
        "disposition": disposition(d),
        "detected_at": d["detection"]["detectedAt"],
        "detection_source": d["detection"]["detectionSource"],
        "evaluated_at": d.get("evaluationCompletedAt"),
        "internet_reachable": _flag(d.get("isInternetReachable"), "reachable", "not reachable"),
        "likely_exploitable": _flag(d.get("isLikelyExploitable"), "likely", "not likely"),
        "rationale": rec.rationale,
    }


def cards(kind: str, document: dict[str, Any]) -> dict[str, Any]:
    """The summary counts, one row. Every count is over the document's records; none is read from the grid."""
    out: Counter[str] = Counter()
    for rec in records(kind, document):
        d = rec.detail
        out["records"] += 1
        out[rec.side] += 1
        if "finalDisposition" not in d:
            out[f"{rec.side}_open"] += 1
            out["open"] += 1
        else:
            out[str(d["finalDisposition"]).lower().replace(" ", "_")] += 1
        if overdue(d) == "overdue":
            out["overdue"] += 1
        if d.get("currentRating") is None:
            out["not_rated"] += 1
        if "evaluationCompletedAt" not in d:
            out["not_evaluated"] += 1
        if d.get("isInternetReachable") is True:
            out["internet_reachable"] += 1
        if d.get("isLikelyExploitable") is True:
            out["likely_exploitable"] += 1
        if d.get("isInternetReachable") is None:
            out["reachability_not_stated"] += 1
        if d.get("isLikelyExploitable") is None:
            out["exploitability_not_stated"] += 1
        out["reductions"] += len(d.get("painReductionEvents") or [])
    keys = (
        "records", "active", "accepted", "open", "active_open", "accepted_open", "overdue", "not_rated",
        "not_evaluated", "internet_reachable", "likely_exploitable", "reachability_not_stated",
        "exploitability_not_stated", "reductions", "remediated", "fully_mitigated", "partially_mitigated",
        "false_positive",
    )  # fmt: skip
    return {k: out[k] for k in keys}


BREAKDOWNS = ("rating", "disposition", "exposure", "detected_month")


def breakdown(kind: str, document: dict[str, Any], by: str) -> list[dict[str, Any]]:
    """Chart rows: `{label, side, n}` for one axis, every category listed even at zero, in a fixed order.

    `exposure` crosses internet reachability with likely exploitability (`label` reachability, `series` exploitability).
    `detected_month` bins `detection.detectedAt` by calendar month (UTC), oldest first, months with no detection omitted.
    """
    if by not in BREAKDOWNS:
        raise ValueError(f"unknown breakdown {by!r}; one of {', '.join(BREAKDOWNS)}")
    recs = list(records(kind, document))
    sides = ["active", "accepted"] if kind == "mrh" else [recs_side(kind)]
    counts: Counter[tuple[str, str]] = Counter()
    if by == "rating":
        order = [*RATINGS, NOT_RATED]
        for rec in recs:
            counts[(rating(rec.detail), rec.side)] += 1
    elif by == "disposition":
        order = [ACTIVE, *DISPOSITIONS]
        for rec in recs:
            counts[(disposition(rec.detail), rec.side)] += 1
    elif by == "exposure":
        reach = {"reachable": "internet-reachable", "not reachable": "not internet-reachable", None: NOT_STATED}
        likely = {"likely": "likely exploitable", "not likely": "not likely exploitable", None: NOT_STATED}
        rows: list[dict[str, Any]] = []
        pairs: Counter[tuple[str, str]] = Counter()
        for rec in recs:
            r = row(rec)
            pairs[(reach[r["internet_reachable"]], likely[r["likely_exploitable"]])] += 1
        for label in reach.values():
            for series in likely.values():
                rows.append({"label": label, "series": series, "n": pairs[(label, series)]})
        return rows
    else:
        months = sorted({rec.detail["detection"]["detectedAt"][:7] for rec in recs})
        order = months
        for rec in recs:
            counts[(rec.detail["detection"]["detectedAt"][:7], rec.side)] += 1
    return [{"label": label, "series": side, "n": counts[(label, side)]} for label in order for side in sides]


def recs_side(kind: str) -> str:
    return "accepted" if kind == "avi" else "active"


def find(kind: str, document: dict[str, Any], tracking_id: str) -> list[Record]:
    """Every record with this provider tracking id (one, in a well-formed report)."""
    return [rec for rec in records(kind, document) if rec.detail["providerTrackingId"] == tracking_id]


def facts(rec: Record) -> list[dict[str, Any]]:
    """One record in full as `{field, value}` rows, in FedRAMP's field order; an absent field is `None`."""
    d = rec.detail
    status = d.get("overdueStatus") or {}
    nxt = d.get("projectedNextReduction") or {}
    out = [
        ("Provider tracking ID", d["providerTrackingId"]),
        ("Accepted", "yes" if rec.side == "accepted" else "no"),
        ("Description", d["vulnerabilityDescription"]),
        ("Detected at", d["detection"]["detectedAt"]),
        ("Detection source", d["detection"]["detectionSource"]),
        ("Potential agency impact", d.get("potentialAgencyImpact")),
        ("Evaluation completed at", d.get("evaluationCompletedAt")),
        ("Current rating", None if d.get("currentRating") is None else f"N{d['currentRating']}"),
        ("Internet-reachable", _flag(d.get("isInternetReachable"), "yes", "no")),
        ("Likely exploitable", _flag(d.get("isLikelyExploitable"), "yes", "no")),
        ("Overdue", _flag(status.get("isOverdue"), "yes", "no") if status else None),
        ("Overdue explanation", status.get("explanation")),
        ("Projected next reduction", nxt.get("estimatedAt")),
        ("Projected rating", None if nxt.get("targetRating") is None else f"N{nxt['targetRating']}"),
        ("Final disposition", d.get("finalDisposition")),
        ("Acceptance rationale", rec.rationale),
        ("Supplementary risk information", d.get("supplementaryRiskInformation")),
    ]
    return [{"field": f, "value": v} for f, v in out]


def reductions(rec: Record) -> list[dict[str, Any]]:
    """The record's PAIN reduction events, oldest first."""
    events = rec.detail.get("painReductionEvents") or []
    return [
        {"reduced_at": e["reducedAt"], "rating": f"N{e['rating']}"}
        for e in sorted(events, key=lambda e: e["reducedAt"])
    ]
