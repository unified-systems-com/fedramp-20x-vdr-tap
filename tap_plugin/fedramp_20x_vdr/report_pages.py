"""The producer of `grift/vdr-reports-page.grift.json`: the kept-report index, one page per kind and the record page.

Spec: specs/spec-fedramp-20x-vdr-v0.md (`req-fedramp-20x-vdr-page-reports`, `-page-report-vdt`, `-page-report-avi`,
`-page-report-mrh`, `-page-report-record`).

The bundle is data built here from one table of pages, so the pages, their panels, their Searches and the edges that
join them cannot drift apart. Every entity id comes from `grift/vdr-reports-page.ids.json`, keyed by a stable name; a
key with no id there is an error, never a fresh id (mint one with `scripts/uuid7` and add it). A test regenerates the
bundle and compares it with the committed file.

    python -m tap_plugin.fedramp_20x_vdr.report_pages          # rewrite the bundle from this module
"""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path
from typing import Any

from .models.vdr_report import KINDS
from .report.summary import KIND_CODES, KIND_LABELS, NOT_STATED

BUNDLE = "grift/vdr-reports-page.grift.json"
IDS = "grift/vdr-reports-page.ids.json"
VERSION = "v0.4.0"
BATCH_NAME = f"fedramp_20x_vdr reports pages {VERSION}"
INDEX = "/fedramp-20x-vdr/reports"
RUNNER = "tap_plugin.fedramp_20x_vdr.searches.report_view"
CHAIN_RUNNER = "tap_plugin.fedramp_20x_vdr.searches.report_chain:vdr-report-chain"

STAT_CARDS = "tap_web/panels/stat_card_panel.html"
TABLE = "tap_web/panels/table_panel.html"
CHART = "tap_web/panels/chart.html"

_TONE_LABELS = {"good": "", "warn": "", "bad": "", "neutral": "", "muted": ""}
_OVERDUE = {"formatter": "toneBadge", "formatter_params": {"tones": {"overdue": "bad"}}, "empty_text": NOT_STATED}
_DISPOSITION = {
    "formatter": "toneBadge",
    "formatter_params": {"tones": {"Remediated": "good", "Fully Mitigated": "good"}},
}


def _ids() -> dict[str, str]:
    return json.loads(resources.files("tap_plugin.fedramp_20x_vdr").joinpath(IDS).read_text())


# -- Searches -------------------------------------------------------------------------------------------------------

_REPORT_ID = {"type": "string", "description": "The kept vdr_report's entity id, from the page URL."}
_KIND = {"type": "string", "enum": list(KINDS), "description": "The report kind the page shows, fixed per slot."}


def _module(key: str, name: str, description: str, properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {
        "name": f"fedramp_20x_vdr — {name}",
        "description": description,
        "search_type": "module",
        "root": "node",
        "definition": {"runner_key": f"{RUNNER}:{key}"},
        "input_schema": {
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": False,
            "description": "The report and what of it to show.",
        },
    }


SEARCHES: dict[str, dict[str, Any]] = {
    "search.index": {
        "name": "fedramp_20x_vdr — kept reports",
        "description": (
            "Every run that kept a VDR report, newest first, one row per run: its FedRAMP ID, scheme, period, when it "
            "was generated, and each kind's page and record count. Read from the vdr_report nodes, not from the files. "
            "A module Search because Gryphon cannot turn a run's reports into columns."
        ),
        "search_type": "module",
        "root": "node",
        "definition": {"runner_key": f"{RUNNER}:vdr-report-runs"},
        "input_schema": {"type": "object", "properties": {}, "additionalProperties": False, "description": "No inputs."},
    },
    "search.chain": {
        "name": "fedramp_20x_vdr — report chain issues",
        "description": "Every gap, overlap and fork in the kept reports' periods (req-fedramp-20x-vdr-period-6).",
        "search_type": "module",
        "root": "node",
        "definition": {"runner_key": CHAIN_RUNNER},
        "input_schema": {
            "type": "object",
            "properties": {
                "fedramp_id": {"type": "string", "description": "Only this FedRAMP ID."},
                "scheme": {"type": "string", "description": "Only this scheme."},
            },
            "additionalProperties": False,
            "description": "Optional filters.",
        },
    },
    "search.header": _module(
        "vdr-report-header",
        "report header",
        "One row: the report's facts, its download, previous and next links, and whether it can be shown as issued. "
        "Bad input is a row that says why. A module Search because the previous and next report need ordering over a "
        "joined pattern, which Gryphon does not have (tap#298).",
        {"report_id": _REPORT_ID, "kind": _KIND},
        ["kind"],
    ),
    "search.cards": _module(
        "vdr-report-cards",
        "report cards",
        "One row per summary card, counted from the kept document. A module Search because the counts are over the "
        "file's records, which are not grid nodes.",
        {"report_id": _REPORT_ID, "kind": _KIND},
        ["report_id", "kind"],
    ),
    "search.breakdown": _module(
        "vdr-report-breakdown",
        "report breakdown",
        "Chart rows {label, series, n} for one axis of the kept document. A module Search for the same reason as the "
        "cards.",
        {
            "report_id": _REPORT_ID,
            "kind": _KIND,
            "by": {
                "type": "string",
                "enum": ["rating", "disposition", "exposure", "detected_month"],
                "description": "The axis, fixed per chart.",
            },
        },
        ["report_id", "kind", "by"],
    ),
    "search.records": _module(
        "vdr-report-records",
        "report records",
        "One row per record of the kept document, in document order. A module Search for the same reason as the cards.",
        {
            "report_id": _REPORT_ID,
            "kind": _KIND,
            "side": {
                "type": "string",
                "enum": ["active", "accepted"],
                "description": "Which records of a Historical VER Activity report, fixed per table.",
            },
            "only": {
                "type": "string",
                "enum": ["overdue", "not_evaluated"],
                "description": "Only the records a summary card counts under this name, fixed per table.",
            },
        },
        ["report_id", "kind"],
    ),
    "search.record_header": _module(
        "vdr-report-record-header",
        "record header",
        "One row naming a record and the report it is in.",
        {"report_id": _REPORT_ID, "tracking_id": {"type": "string", "description": "The providerTrackingId."}},
        ["report_id", "tracking_id"],
    ),
    "search.record": _module(
        "vdr-report-record",
        "record facts",
        "One record of a kept document in full, one row per FedRAMP field.",
        {"report_id": _REPORT_ID, "tracking_id": {"type": "string", "description": "The providerTrackingId."}},
        ["report_id", "tracking_id"],
    ),
    "search.reductions": _module(
        "vdr-report-reductions",
        "record reductions",
        "One record's PAIN reduction events, oldest first.",
        {"report_id": _REPORT_ID, "tracking_id": {"type": "string", "description": "The providerTrackingId."}},
        ["report_id", "tracking_id"],
    ),
}


# -- Panels ---------------------------------------------------------------------------------------------------------


def _named_link(field: str, title: str) -> dict[str, Any]:
    """A link whose text is the row's own value: a name where the entity has one, else its id."""
    return {
        "field": field,
        "title": title,
        "widthGrow": 2,
        "formatter": "link",
        "formatter_params": {"href_field": f"{field}_url", "external": False},
        "empty_text": "none",
    }


def _link(field: str, title: str, text: str) -> dict[str, Any]:
    return {
        "field": field,
        "title": title,
        "formatter": "link",
        "formatter_params": {"href_field": field, "text": text, "external": False},
        "empty_text": "none",
    }


def _header_panel() -> dict[str, Any]:
    datetime_line = {"formatter": "datetime"}
    return {
        "name": "Report",
        "description": "",
        "view": STAT_CARDS,
        "config": {
            "title_field": "title",
            "title_style": "bold",
            "layout": "figure_right",
            "value_field": "record_count",
            "value_formatter": "integer",
            "unit": "records",
            "hide_header": True,
            "lines": [
                {"field": "kind_label", "placement": "header"},
                {"label": "Scheme", "field": "scheme"},
                {"label": "Class", "field": "fedramp_class"},
                {"label": "Period from", "field": "period_from", **datetime_line},
                {"label": "Period to", "field": "period_to", **datetime_line},
                {"label": "Generated", "field": "generated_at", **datetime_line},
                {"label": "Reporting start", "field": "reporting_start", **datetime_line},
                {"label": "Schema", "field": "schema_id"},
                {"label": "Schema version", "field": "schema_version"},
            ],
            "null_text": NOT_STATED,
            "missing_text": "not available",
            "tone_labels": _TONE_LABELS,
        },
    }


def _links_panel() -> dict[str, Any]:
    return {
        "name": "Links",
        "description": "",
        "view": TABLE,
        "config": {
            "chrome": "minimal",
            "hide_header": True,
            "default_page_size": 1,
            "columns": [
                _link("download_url", "File", "Download the JSON"),
                _link("previous_url", "Previous", "Previous report"),
                _link("next_url", "Next", "Next report"),
                _named_link("run", "Run"),
                _named_link("run_configuration", "Configuration"),
                _link("other_url", "Its own page", "Open on its page"),
                _link("index_url", "All", "All kept reports"),
            ],
        },
    }


def _back_panel() -> dict[str, Any]:
    """The one row that leads a per-card page: back to the whole report, its file, and the list."""
    return {
        "name": "Links",
        "description": "",
        "view": TABLE,
        "config": {
            "chrome": "minimal",
            "hide_header": True,
            "default_page_size": 1,
            "columns": [
                _link("report_url", "Report", "The whole report"),
                _link("download_url", "File", "Download the JSON"),
                _link("index_url", "All", "All kept reports"),
            ],
        },
    }


def _cards_panel() -> dict[str, Any]:
    return {
        "name": "Summary",
        "description": "",
        "view": STAT_CARDS,
        "config": {
            "title_field": "card",
            "value_field": "n",
            "value_formatter": "integer",
            "value_link_field": "url",
            "tone": {"field": "tone", "map": {t: t for t in ("good", "warn", "bad", "neutral", "muted")}},
            "zero_tone": "muted",
            "tone_text": True,
            "tone_labels": _TONE_LABELS,
            "hide_header": True,
            "null_text": NOT_STATED,
        },
    }


CHART_TITLES = {
    "rating": "Current Rating",
    "disposition": "Final Disposition",
    "exposure": "Reachability And Exploitability",
    "detected_month": "Detected By Month",
}


def _chart_panel(by: str, stacked_sides: bool) -> dict[str, Any]:
    title = CHART_TITLES[by]
    option: dict[str, Any] = {
        "tooltip": {"trigger": "axis", "axisPointer": {"type": "shadow"}},
        "grid": {"left": 48, "right": 16, "top": 32, "bottom": 56},
        "xAxis": {"type": "category", "axisLabel": {"interval": 0, "rotate": 30 if by == "detected_month" else 0}},
        "yAxis": {"type": "value", "minInterval": 1},
        "series": [{"type": "bar", "stack": "total"}],
    }
    if stacked_sides or by == "exposure":
        option["legend"] = {"top": 0}
    return {
        "name": title,
        "description": "",
        "view": CHART,
        "config": {
            "option": option,
            "series_by": {"category": "label", "series": "series", "value": "n"},
            "height": 280,
            "empty_text": "The report has no records.",
            "aria_label": title,
        },
    }


ONLY_NAMES = {"overdue": "Overdue Records", "not_evaluated": "Not Evaluated Records"}
#: The dedicated tables per kind: one for each of these summary cards the kind has.
ONLY_TABLES = {"vdt": ("overdue", "not_evaluated"), "avi": ("overdue", "not_evaluated"), "mrh": ("overdue",)}


def _records_panel(kind: str, side: str | None, only: str | None = None) -> dict[str, Any]:
    columns: list[dict[str, Any]] = [
        {
            "field": "tracking_id",
            "title": "Provider Tracking ID",
            "width": 220,
            "formatter": "link",
            "formatter_params": {"href_field": "record_url", "external": False},
        },
        {"field": "description", "title": "Description", "widthGrow": 4, "wrap": True},
        {"field": "rating", "title": "Rating", "width": 100},
    ]
    if only == "not_evaluated":
        columns.append({"field": "evaluated_at", "title": "Evaluated", "width": 130, "empty_text": "not evaluated"})
    elif (side == "accepted" or kind == "avi") and only is None:
        columns.append({"field": "rationale", "title": "Acceptance Rationale", "widthGrow": 3, "wrap": True})
    else:
        columns.append({"field": "overdue", "title": "Overdue", "width": 130, **_OVERDUE})
    columns += [
        {"field": "disposition", "title": "Disposition", "width": 170, **_DISPOSITION},
        {"field": "detected_at", "title": "Detected", "width": 190, "formatter": "datetime"},
    ]
    name = ONLY_NAMES[only] if only else {"active": "Active Records", "accepted": "Accepted Records", None: "Records"}[side]
    return {
        "name": name,
        "description": "",
        "view": TABLE,
        "config": {
            "quick_filter": True,
            "default_page_size": 25,
            "striped": True,
            "empty_text": "None." if only else "The report has no records here.",
            "columns": columns,
        },
    }


# -- Pages ----------------------------------------------------------------------------------------------------------

CHARTS = {"vdt": ("rating", "disposition", "exposure", "detected_month"), "avi": ("rating", "disposition"),
          "mrh": ("rating", "disposition", "detected_month")}  # fmt: skip


def _slot(slot: str, panel: str, search: str, inputs: dict[str, str] | None = None) -> dict[str, Any]:
    return {"slot": slot, "panel": panel, "search": search, "inputs": inputs or {}}


def pages() -> list[dict[str, Any]]:
    """Each page: its key, node fields, its layout as bands of slots, and per slot the panel, Search and fixed inputs."""
    out: list[dict[str, Any]] = [
        {
            "key": "page.index",
            "name": "VDR Reports",
            "slug": INDEX,
            "discoverable": True,
            "description": "",
            "bands": [
                [("12fr", [_slot("vdr-reports-list", "panel.index", "search.index")])],
                [("12fr", [_slot("vdr-reports-chain", "panel.chain", "search.chain")])],
            ],
        }
    ]
    for kind in KINDS:
        k = {"kind": kind}
        mrh = kind == "mrh"
        charts = [
            _slot(
                f"vdr-{kind}-chart-{by.replace('_', '-')}",
                f"panel.{kind}.chart.{by}",
                "search.breakdown",
                {**k, "by": by},
            )
            for by in CHARTS[kind]
        ]
        tables = (
            [_slot(f"vdr-{kind}-active", f"panel.{kind}.records.active", "search.records", {**k, "side": "active"}),
             _slot(f"vdr-{kind}-accepted", f"panel.{kind}.records.accepted", "search.records", {**k, "side": "accepted"})]
            if mrh
            else [_slot(f"vdr-{kind}-records", f"panel.{kind}.records", "search.records", k)]
        )  # fmt: skip
        only_tables = [
            _slot(f"vdr-{kind}-{only.replace('_', '-')}", f"panel.{kind}.records.{only}", "search.records", {**k, "only": only})
            for only in ONLY_TABLES[kind]
        ]  # fmt: skip
        bands: list[list[tuple[str, list[dict[str, Any]]]]] = [
            [("12fr", [_slot(f"vdr-{kind}-links", f"panel.{kind}.links", "search.header", k)])],
            [("12fr", [_slot(f"vdr-{kind}-header", f"panel.{kind}.header", "search.header", k)])],
            [("12fr", [_slot(f"vdr-{kind}-cards", f"panel.{kind}.cards", "search.cards", k)])],
            *([("12fr", [t])] for t in only_tables),
        ]  # fmt: skip
        for i in range(0, len(charts), 2):
            bands.append([("6fr", [c]) for c in charts[i : i + 2]])
        bands += [[("12fr", [t])] for t in tables]
        out.append(
            {
                "key": f"page.{kind}",
                "name": KIND_LABELS[kind],
                "slug": f"{INDEX}/{kind}",
                "discoverable": False,
                "description": "",
                "bands": bands,
            }
        )
        # One page per card that has a dedicated table: that table alone, under a row of links back. A card on the
        # report page opens it (owner's list, 2026-12-21, Issue# 144).
        # WORKAROUND(unified-systems-com/tap#2186): a page slot has no anchor, so a card cannot link to the table
        # under it on the report page; with one, these pages go and the card links to the slot.
        for only, table in zip(ONLY_TABLES[kind], only_tables, strict=True):
            out.append(
                {
                    "key": f"page.{kind}.{only}",
                    "name": f"{KIND_CODES[kind]} {ONLY_NAMES[only]}",
                    "slug": f"{INDEX}/{kind}/{only.replace('_', '-')}",
                    "discoverable": False,
                    "description": "",
                    "bands": [
                        [("12fr", [_slot(f"vdr-{kind}-back", f"panel.{kind}.back", "search.header", k)])],
                        [("12fr", [table])],
                    ],
                }
            )
    out.append(
        {
            "key": "page.record",
            "name": "VDR Report Record",
            "slug": f"{INDEX}/record",
            "discoverable": False,
            "description": "",
            "bands": [
                [("12fr", [_slot("vdr-record-header", "panel.record.header", "search.record_header")])],
                [
                    ("8fr", [_slot("vdr-record-facts", "panel.record.facts", "search.record")]),
                    ("4fr", [_slot("vdr-record-reductions", "panel.record.reductions", "search.reductions")]),
                ],
            ],  # fmt: skip
        }
    )
    return out


def panels() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {
        "panel.index": {
            "name": "Kept Reports",
            "description": "",
            "view": TABLE,
            "config": {
                "quick_filter": True,
                "default_page_size": 25,
                "striped": True,
                "empty_text": "No report has been kept yet.",
                "columns": [
                    {"field": "generated_at", "title": "Generated", "width": 200, "formatter": "datetime"},
                    {"field": "fedramp_id", "title": "FedRAMP ID", "widthGrow": 2},
                    {"field": "scheme", "title": "Scheme", "widthGrow": 1},
                    {"field": "period_from", "title": "Period From", "width": 200, "formatter": "datetime"},
                    *(
                        {
                            "field": kind,
                            "title": code,
                            "width": 170,
                            "formatter": "link",
                            "formatter_params": {"href_field": f"{kind}_url", "external": False},
                            "empty_text": "none",
                            "header_tooltip": KIND_LABELS[kind],
                        }
                        for kind, code in KIND_CODES.items()
                    ),
                ],
            },
        },
        "panel.chain": {
            "name": "Period Chain Issues",
            "description": "",
            "view": TABLE,
            "config": {
                "default_page_size": 25,
                "empty_text": "No gap, overlap or fork: every chain joins end to start.",
                "columns": [
                    {
                        "field": "issue",
                        "title": "Issue",
                        "width": 110,
                        "formatter": "toneBadge",
                        "formatter_params": {"tones": {"gap": "bad", "overlap": "warn", "fork": "bad"}},
                    },
                    {"field": "fedramp_id", "title": "FedRAMP ID", "widthGrow": 2},
                    {"field": "scheme", "title": "Scheme", "widthGrow": 1},
                    {"field": "kind", "title": "Kind", "width": 80},
                    {
                        "field": "before_period_to",
                        "title": "Earlier Report Ends",
                        "width": 200,
                        "formatter": "datetime",
                    },
                    {
                        "field": "after_period_from",
                        "title": "Later Report Starts",
                        "width": 200,
                        "formatter": "datetime",
                    },
                ],  # fmt: skip
            },
        },
        "panel.record.header": {
            "name": "Record",
            "description": "",
            "view": TABLE,
            "config": {
                "chrome": "minimal",
                "default_page_size": 1,
                "columns": [
                    {"field": "tracking_id", "title": "Provider Tracking ID", "widthGrow": 2},
                    {"field": "side", "title": "Records", "width": 110},
                    {
                        "field": "report",
                        "title": "Report",
                        "widthGrow": 2,
                        "formatter": "link",
                        "formatter_params": {"href_field": "report_url", "external": False},
                    },
                    {"field": "fedramp_id", "title": "FedRAMP ID", "widthGrow": 1},
                    {"field": "generated_at", "title": "Generated", "width": 200, "formatter": "datetime"},
                ],  # fmt: skip
            },
        },
        "panel.record.facts": {
            "name": "As Issued",
            "description": "",
            "view": TABLE,
            "config": {
                "chrome": "minimal",
                "default_page_size": 50,
                "columns": [
                    {"field": "field", "title": "Field", "width": 240},
                    {"field": "value", "title": "Value", "widthGrow": 4, "wrap": True, "empty_text": NOT_STATED},
                ],
            },
        },
        "panel.record.reductions": {
            "name": "PAIN Reductions",
            "description": "",
            "view": TABLE,
            "config": {
                "chrome": "minimal",
                "default_page_size": 50,
                "empty_text": "The report lists no reduction for this record.",
                "columns": [
                    {"field": "reduced_at", "title": "Reduced At", "widthGrow": 2, "formatter": "datetime"},
                    {"field": "rating", "title": "Rating After", "width": 120},
                ],
            },
        },
    }
    for kind in KINDS:
        out[f"panel.{kind}.header"] = _header_panel()
        out[f"panel.{kind}.links"] = _links_panel()
        out[f"panel.{kind}.back"] = _back_panel()
        out[f"panel.{kind}.cards"] = _cards_panel()
        for by in CHARTS[kind]:
            out[f"panel.{kind}.chart.{by}"] = _chart_panel(by, kind == "mrh")
        if kind == "mrh":
            out[f"panel.{kind}.records.active"] = _records_panel(kind, "active")
            out[f"panel.{kind}.records.accepted"] = _records_panel(kind, "accepted")
        else:
            out[f"panel.{kind}.records"] = _records_panel(kind, None)
        for only in ONLY_TABLES[kind]:
            out[f"panel.{kind}.records.{only}"] = _records_panel(kind, None, only)
    return out


def keys() -> list[str]:
    """Every stable key the bundle needs an id for, in bundle order."""
    out = ["batch", *SEARCHES]
    for key in panels():
        out += [key, f"{key}/USES_SEARCH"]
    for page in pages():
        out.append(page["key"])
        out += [f"{page['key']}/{s['slot']}" for band in page["bands"] for _w, slots in band for s in slots]
    return out


def _panel_search(page_list: list[dict[str, Any]]) -> dict[str, str]:
    found: dict[str, str] = {}
    for page in page_list:
        for band in page["bands"]:
            for _w, slots in band:
                for s in slots:
                    if found.setdefault(s["panel"], s["search"]) != s["search"]:
                        raise ValueError(f"{s['panel']} is bound to two Searches")
    return found


def build() -> dict[str, Any]:
    """The bundle, as the committed file holds it."""
    ids = _ids()
    missing = [k for k in keys() if k not in ids]
    if missing:
        raise KeyError(f"no id in {IDS} for: {', '.join(missing)} (mint each with scripts/uuid7)")
    page_list, panel_map = pages(), panels()
    bound = _panel_search(page_list)
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    for key, search in SEARCHES.items():
        nodes.append({"entity": {"entity_id": ids[key], "entity_type": "search", "name": search["name"], "dimensions": {}},
                      "node": search})  # fmt: skip
    for key, panel in panel_map.items():
        slug = "vdr-" + key.removeprefix("panel.").replace(".", "-").replace("_", "-")
        nodes.append(
            {
                "entity": {"entity_id": ids[key], "entity_type": "panel", "name": panel["name"], "dimensions": {"tap.graph": "web"}},
                "node": {"name": panel["name"], "slug": slug, "description": panel["description"], "view": panel["view"],
                         "config": panel["config"]},
            }
        )  # fmt: skip
        edges.append(
            {
                "entity": {"entity_id": ids[f"{key}/USES_SEARCH"], "entity_type": "edge",
                           "name": f"{panel['name']} USES_SEARCH", "dimensions": {}},
                "edge": {"from_entity_id": ids[key], "to_entity_id": ids[bound[key]], "edge_type": "USES_SEARCH",
                         "properties": {}},
            }
        )  # fmt: skip
    for page in page_list:
        columns: dict[str, Any] = {}
        n = 0
        for band_no, band in enumerate(page["bands"], start=1):
            for width, slots in band:
                n += 1
                rows = {f"row-{i}": {"panel-id": s["slot"], "height": "auto"} for i, s in enumerate(slots, start=1)}
                columns[f"col-{n}"] = {"width": width, "band": band_no, "rows": rows}
                for s in slots:
                    props: dict[str, Any] = {"hotlink": {"model": "page", "spec": "page-panels", "value": s["slot"]}}
                    if s["inputs"]:
                        props["inputs"] = s["inputs"]
                    edges.append(
                        {
                            "entity": {"entity_id": ids[f"{page['key']}/{s['slot']}"], "entity_type": "edge",
                                       "name": f"{page['name']} USES_PANEL {s['slot']}", "dimensions": {}},
                            "edge": {"from_entity_id": ids[page["key"]], "to_entity_id": ids[s["panel"]],
                                     "edge_type": "USES_PANEL", "properties": props},
                        }
                    )  # fmt: skip
        nodes.append(
            {
                "entity": {"entity_id": ids[page["key"]], "entity_type": "page", "name": page["name"], "dimensions": {"tap.graph": "web"}},
                "node": {"name": page["name"], "slug": page["slug"], "discoverable": page["discoverable"],
                         "description": page["description"], "layout": {"columns": columns}},
            }
        )  # fmt: skip
    return {
        "metadata": {
            "grift_version": "1",
            "spine_version": 2,
            "type_versions": {"USES_PANEL": 1, "USES_SEARCH": 1, "batch": 2, "page": 1, "panel": 1, "search": 1},
        },
        "_reserved": {},
        "batches": [
            {
                "batch_entity": {
                    "entity_id": ids["batch"],
                    "entity_type": "batch",
                    "name": BATCH_NAME,
                    "dimensions": {},
                },
                "batch_node": {
                    "source": "tap_plugin.fedramp_20x_vdr.grift.vdr-reports-page",
                    "name": BATCH_NAME,
                    "description": (
                        "The kept VDR reports: a list of every report with its period-chain issues, one page per kind "
                        "(VER-RPT-VDT, VER-RPT-AVI, VER-TFR-MRH) that reads the kept file as issued and summarizes it "
                        "in cards, charts and a table, and a page for one record in full. Produced by "
                        "tap_plugin/fedramp_20x_vdr/report_pages.py."
                    ),
                },
                "nodes": nodes,
                "edges": edges,
            }
        ],
    }


def render() -> str:
    return json.dumps(build(), indent=2, ensure_ascii=False) + "\n"


if __name__ == "__main__":  # pragma: no cover - the developer's regenerate step
    Path(__file__).with_name("grift").joinpath(Path(BUNDLE).name).write_text(render())
