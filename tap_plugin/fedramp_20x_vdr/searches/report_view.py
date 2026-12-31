"""The report pages' module Search runners (`req-fedramp-20x-vdr-report-read`, `-page-report-*`).

Each runner shows one kept report as it was issued: it reads the report's file through `report.summary.load`, which
refuses a report it cannot read as issued, and projects the parsed document. Nothing is read from the grid's current
state except the report node, its file node and, for the header, the other reports of its chain.

Inputs: `report_id` comes from the page URL; `kind` is fixed on each page's `USES_PANEL` edge, so a report of another
kind is refused with the name of its own (`req-fedramp-20x-vdr-report-read-3`). A refusal raises: the panel shows the
reason as a stated error, never an empty table. The header alone answers bad input with a row, so the page always says
what it is looking at and links back to the index; where the report cannot be shown, the row's `title` is the reason.

`vdr-report-runs` is the list of kept reports, one row per run: a run keeps at most one report of each kind (the
report's natural key is the run and the kind), so the row carries each kind's page and record count side by side.

A runner returns every row; the table panel pages them with a true total (`req-web-stdpanel-table-rows-3`). Each request
re-reads the file, checks its digest and size, and re-parses it; the schema is not re-run (Q255 a) and there is no cache
(owner rulings 2026-12-18, measured costs in the spec).
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlencode

from tap_grid.models import Search

from ..models.vdr_report import KINDS
from ..report import summary

INDEX = "/fedramp-20x-vdr/reports"

_REPORT_ID = {"type": "string", "description": "The kept vdr_report's entity id, from the page URL."}
_KIND = {"type": "string", "enum": list(KINDS), "description": "The kind the page shows, fixed on its USES_PANEL edge."}

#: The dedicated tables: the records one summary card counts, by the card's own test (`summary.cards`).
ONLY: dict[str, Any] = {
    "overdue": lambda detail: summary.overdue(detail) == "overdue",
    "not_evaluated": lambda detail: "evaluationCompletedAt" not in detail,
}

HEADER_INPUTS: dict[str, Any] = {
    "type": "object",
    "properties": {"report_id": _REPORT_ID, "kind": _KIND},
    "required": ["kind"],
    "additionalProperties": False,
}
REPORT_INPUTS: dict[str, Any] = {
    "type": "object",
    "properties": {"report_id": _REPORT_ID, "kind": _KIND},
    "required": ["report_id", "kind"],
    "additionalProperties": False,
}
BREAKDOWN_INPUTS: dict[str, Any] = {
    "type": "object",
    "properties": {
        "report_id": _REPORT_ID,
        "kind": _KIND,
        "by": {"type": "string", "enum": list(summary.BREAKDOWNS), "description": "The axis, fixed per chart."},
    },
    "required": ["report_id", "kind", "by"],
    "additionalProperties": False,
}
RECORDS_INPUTS: dict[str, Any] = {
    "type": "object",
    "properties": {
        "report_id": _REPORT_ID,
        "kind": _KIND,
        "side": {
            "type": "string",
            "enum": ["active", "accepted"],
            "description": "Which records of a Historical VER Activity report, fixed per table.",
        },
        "only": {
            "type": "string",
            "enum": list(ONLY),
            "description": "Only the records a summary card counts under this name, fixed per table.",
        },
    },
    "required": ["report_id", "kind"],
    "additionalProperties": False,
}
RECORD_INPUTS: dict[str, Any] = {
    "type": "object",
    "properties": {
        "report_id": _REPORT_ID,
        "tracking_id": {"type": "string", "description": "The record's providerTrackingId, from the page URL."},
    },
    "required": ["report_id", "tracking_id"],
    "additionalProperties": False,
}


def _envelope(rows: list[dict[str, Any]]) -> dict[str, Any]:
    return {"nodes": [], "edges": [], "rows": rows, "info": {"row_count": len(rows)}, "warnings": {}}


def _unknown(inputs: dict[str, Any], schema: dict[str, Any]) -> None:
    unknown = sorted(set(inputs) - set(schema["properties"]))
    if unknown:
        raise ValueError(f"unknown input {', '.join(unknown)}")


def page_url(kind: str, report_id: str) -> str:
    return f"{INDEX}/{kind}?{urlencode({'report_id': report_id})}"


def only_url(kind: str, only: str, report_id: str) -> str:
    """The page that holds only the records one summary card counts (`ONLY`), for one report."""
    return f"{INDEX}/{kind}/{only.replace('_', '-')}?{urlencode({'report_id': report_id})}"


# -- the list: one row per run ----------------------------------------------------------------------------------------

RUNS_INPUTS: dict[str, Any] = {"type": "object", "properties": {}, "additionalProperties": False}


def run_rows(*, db_alias: str) -> list[dict[str, Any]]:
    """Every run that kept a report, newest first. Per kind: `<kind>` (the record count as text), `<kind>_records`,
    `<kind>_id` and `<kind>_url`, each None where the run kept no report of that kind. The run's own facts
    (`fedramp_id`, `scheme`, `period_from`, `period_to`) are read from its first report in kind order;
    `generated_at` is the latest among its reports."""
    from tap_grid.gryphon import read_scope

    from ..models.vdr_report import Fedramp20xVdrReport

    by_run: dict[str, dict[str, Any]] = {}
    for report in read_scope.node_relation(read_scope.DEFAULT_SCOPE, Fedramp20xVdrReport, db_alias=db_alias):
        by_run.setdefault(str(report.tap_run_id), {})[str(report.kind)] = report
    rows = []
    for run_id, reports in by_run.items():
        first = next(reports[kind] for kind in (*KINDS, *sorted(reports)) if kind in reports)
        row: dict[str, Any] = {
            "run_id": run_id,
            "generated_at": _iso(max(r.generated_at for r in reports.values())),
            "fedramp_id": first.fedramp_id,
            "scheme": first.scheme,
            "period_from": _iso(first.period_from),
            "period_to": _iso(first.period_to),
        }
        for kind in KINDS:
            report = reports.get(kind)
            row[kind] = None if report is None else f"{report.record_count:,} records"
            row[f"{kind}_records"] = None if report is None else report.record_count
            row[f"{kind}_id"] = None if report is None else str(report.entity_id)
            row[f"{kind}_url"] = None if report is None else page_url(kind, str(report.entity_id))
        rows.append(row)
    rows.sort(key=lambda r: (r["generated_at"], r["run_id"]), reverse=True)
    return rows


def vdr_report_runs(search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """`vdr-report-runs`: the kept reports, one row per run (`req-fedramp-20x-vdr-page-reports`)."""
    _unknown(inputs, RUNS_INPUTS)
    return _envelope(run_rows(db_alias=db_alias))


# -- header ---------------------------------------------------------------------------------------------------------


def _iso(value: Any) -> str | None:
    return None if value is None else value.isoformat()


def _neighbours(report: Any, *, db_alias: str) -> tuple[Any, Any]:
    """The reports just before and after this one in its chain: same FedRAMP ID, scheme and kind, by period."""
    from tap_grid.gryphon import read_scope

    from ..models.vdr_report import Fedramp20xVdrReport

    rel = read_scope.node_relation(read_scope.DEFAULT_SCOPE, Fedramp20xVdrReport, db_alias=db_alias).filter(
        fedramp_id=report.fedramp_id, scheme=report.scheme, kind=report.kind
    )
    order = sorted(rel, key=lambda r: (r.period_from, r.period_to, r.generated_at, str(r.entity_id)))
    ids = [str(r.entity_id) for r in order]
    at = ids.index(str(report.entity_id))
    return (order[at - 1] if at > 0 else None), (order[at + 1] if at + 1 < len(order) else None)


def _named(entity_ids: list[str], *, db_alias: str) -> dict[str, tuple[str, str]]:
    """Each id that is a live entity: its name (empty when it has none of its own) and its page on core's viewer."""
    from tap_grid.gryphon import read_scope

    rows = read_scope.node_relation(read_scope.DEFAULT_SCOPE, None, db_alias=db_alias).filter(pk__in=entity_ids)
    out = {}
    for pk, name, entity_type in rows.values_list("pk", "name", "entity_type"):
        own = (name or "").strip()
        out[str(pk)] = ("" if own == str(pk) else own, f"/object/{entity_type}/entity--{pk}/")
    return out


def header_row(report_id: str | None, kind: str, *, db_alias: str) -> dict[str, Any]:
    """The page's header facts, or, for bad input, a row that says why and links back to the index. `title` is the
    FedRAMP ID of a report that can be shown, and otherwise the reason it cannot (`state` repeats it)."""
    base: dict[str, Any] = {"kind_label": summary.KIND_LABELS[kind], "index_url": INDEX}
    if not report_id:
        return {**base, "title": "No report chosen", "state": "Open a report from the list of kept reports."}
    try:
        report = summary.report_node(report_id, db_alias=db_alias)
        if str(report.kind) != kind:
            own = str(report.kind)
            return {
                **base,
                "title": f"This report is a {summary.KIND_CODES.get(own, own)}; open it on its own page.",
                "state": f"This report is a {summary.KIND_CODES.get(own, own)}; open it on its own page.",
                "other_url": page_url(own, report_id) if own in KINDS else None,
            }
        summary.check_identity(report)
        file_row, _sha = summary.file_of(report, db_alias=db_alias)
        # The header reads no bytes, so it claims only what it checked: the schema is one the plugin reads and the
        # one file's digest matches its record. Reading and validating the bytes is each panel's, which says so if it
        # cannot (review round 1 on PR #120).
        state = (
            "Kept file found and its recorded schema is one this plugin reads. Each panel below reads the file, checks "
            "its digest and size against the record, and says so if it cannot."
        )
        file_id = str(file_row.entity_id)
    except summary.ReportUnreadable as exc:
        if exc.reason in ("bad_id", "not_found"):
            return {**base, "title": str(exc), "state": str(exc)}
        report = summary.report_node(report_id, db_alias=db_alias)
        state, file_id = f"Cannot be shown as issued: {exc}", None
    before, after = _neighbours(report, db_alias=db_alias)
    run_id, configuration_id = str(report.tap_run_id), str(report.run_configuration_id)
    named = _named([run_id, configuration_id], db_alias=db_alias)
    run_name, run_url = named.get(run_id, ("", None))
    configuration_name, configuration_url = named.get(configuration_id, ("", None))
    return {
        **base,
        "title": report.fedramp_id if file_id else state,
        "state": state,
        "scheme": report.scheme,
        "fedramp_class": report.fedramp_class,
        "period_from": _iso(report.period_from),
        "period_to": _iso(report.period_to),
        "generated_at": _iso(report.generated_at),
        "reporting_start": _iso(report.reporting_start),
        "schema_id": report.schema_id,
        "schema_version": report.schema_version,
        "record_count": report.record_count,
        "run_id": run_id,
        "run": run_name or run_id,
        "run_url": run_url,
        "run_configuration_id": configuration_id,
        "run_configuration": f"{configuration_name or configuration_id} revision {report.run_configuration_version}",
        "run_configuration_url": configuration_url,
        "certification_package_overview_uri": report.certification_package_overview_uri,
        "file_id": file_id,
        "download_url": f"/files/{file_id}/download" if file_id else None,
        "report_url": page_url(kind, report_id),
        "previous_url": page_url(kind, str(before.entity_id)) if before else None,
        "next_url": page_url(kind, str(after.entity_id)) if after else None,
    }


def vdr_report_header(search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """`vdr-report-header`: one row of the report's facts, its links, and whether it can be shown as issued."""
    _unknown(inputs, HEADER_INPUTS)
    return _envelope([header_row(inputs.get("report_id"), inputs["kind"], db_alias=db_alias)])


# -- cards ----------------------------------------------------------------------------------------------------------

#: The cards per kind: (label, count key, tone). Tones are the pages' shared vocabulary: bad is overdue, good is
#: remediated or fully mitigated, warn is not evaluated or not rated, neutral is a plain count. A rating is never toned.
CARDS: dict[str, tuple[tuple[str, str, str], ...]] = {
    "vdt": (
        ("Records", "records", "neutral"),
        ("Still open", "open", "neutral"),
        ("Overdue", "overdue", "bad"),
        ("Not evaluated", "not_evaluated", "warn"),
        ("Not rated", "not_rated", "warn"),
        ("Remediated or fully mitigated", "resolved", "good"),
    ),
    "avi": (
        ("Accepted records", "records", "neutral"),
        ("Still open", "open", "neutral"),
        ("Overdue", "overdue", "bad"),
        ("Not evaluated", "not_evaluated", "warn"),
        ("Not rated", "not_rated", "warn"),
    ),
    "mrh": (
        ("Active", "active", "neutral"),
        ("Accepted", "accepted", "neutral"),
        ("Still open", "open", "neutral"),
        ("Overdue", "overdue", "bad"),
        ("Not rated", "not_rated", "warn"),
        ("Remediated or fully mitigated", "resolved", "good"),
    ),
}


def card_rows(kind: str, document: dict[str, Any], report_id: str | None = None) -> list[dict[str, Any]]:
    """One row per summary card. A card that has a dedicated table (`ONLY`) and counts at least one record carries
    `url`, the page that holds only those records; every other card has none and shows its figure as plain text."""
    counts = summary.cards(kind, document)
    counts["resolved"] = counts["remediated"] + counts["fully_mitigated"]
    rows = []
    for label, key, tone in CARDS[kind]:
        linked = report_id is not None and key in ONLY and counts[key] > 0
        rows.append({"card": label, "n": counts[key], "tone": tone, "url": only_url(kind, key, report_id) if linked else None})
    return rows


def vdr_report_cards(search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """`vdr-report-cards`: one row per summary card, counted from the document."""
    _unknown(inputs, REPORT_INPUTS)
    loaded = summary.load(inputs["report_id"], db_alias=db_alias, kind=inputs["kind"])
    with summary.shaped():
        return _envelope(card_rows(loaded.kind, loaded.document, inputs["report_id"]))


def vdr_report_breakdown(
    search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full"
) -> dict[str, Any]:
    """`vdr-report-breakdown`: chart rows `{label, series, n}` for one axis of the document."""
    _unknown(inputs, BREAKDOWN_INPUTS)
    loaded = summary.load(inputs["report_id"], db_alias=db_alias, kind=inputs["kind"])
    with summary.shaped():
        return _envelope(summary.breakdown(loaded.kind, loaded.document, inputs["by"]))


def record_rows(
    report_id: str, kind: str, document: dict[str, Any], side: str | None, only: str | None = None
) -> list[dict[str, Any]]:
    rows = []
    for rec in summary.records(kind, document):
        if side is not None and rec.side != side:
            continue
        if only is not None and not ONLY[only](rec.detail):
            continue
        r = summary.row(rec)
        query = urlencode({"report_id": report_id, "tracking_id": rec.detail["providerTrackingId"]})
        r["record_url"] = f"{INDEX}/record?{query}"
        rows.append(r)
    return rows


def vdr_report_records(search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """`vdr-report-records`: one row per record of the document, in document order."""
    _unknown(inputs, RECORDS_INPUTS)
    kind, side, only = inputs["kind"], inputs.get("side"), inputs.get("only")
    if only is not None and only not in ONLY:
        raise ValueError(f"only must be one of {', '.join(ONLY)}")
    if kind == "mrh" and side is None and only is None:
        raise ValueError("a Historical VER Activity table names its side: active or accepted")
    loaded = summary.load(inputs["report_id"], db_alias=db_alias, kind=kind)
    with summary.shaped():
        return _envelope(record_rows(inputs["report_id"], loaded.kind, loaded.document, side, only))


# -- one record ------------------------------------------------------------------------------------------------------


def _one(inputs: dict[str, Any], *, db_alias: str) -> tuple[summary.Loaded, summary.Record]:
    loaded = summary.load(inputs["report_id"], db_alias=db_alias)
    with summary.shaped():
        found = summary.find(loaded.kind, loaded.document, inputs["tracking_id"])
    if not found:
        raise ValueError("The report has no record with this provider tracking ID.")
    if len(found) > 1:
        raise ValueError(f"The report has {len(found)} records with this provider tracking ID.")
    return loaded, found[0]


def vdr_report_record(search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """`vdr-report-record`: one record in full, one `{field, value}` row per FedRAMP field."""
    _unknown(inputs, RECORD_INPUTS)
    _loaded, rec = _one(inputs, db_alias=db_alias)
    with summary.shaped():
        return _envelope(summary.facts(rec))


def vdr_report_record_header(
    search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full"
) -> dict[str, Any]:
    """`vdr-report-record-header`: one row naming the record and the report it is in, with a link back to that report."""
    _unknown(inputs, RECORD_INPUTS)
    loaded, rec = _one(inputs, db_alias=db_alias)
    report = loaded.report
    return _envelope(
        [
            {
                "tracking_id": rec.detail["providerTrackingId"],
                "side": rec.side,
                "report": summary.KIND_LABELS[loaded.kind],
                "report_url": page_url(loaded.kind, inputs["report_id"]),
                "fedramp_id": report.fedramp_id,
                "generated_at": _iso(report.generated_at),
            }
        ]
    )


def vdr_report_reductions(
    search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full"
) -> dict[str, Any]:
    """`vdr-report-reductions`: the record's PAIN reduction events, oldest first."""
    _unknown(inputs, RECORD_INPUTS)
    _loaded, rec = _one(inputs, db_alias=db_alias)
    with summary.shaped():
        return _envelope(summary.reductions(rec))
