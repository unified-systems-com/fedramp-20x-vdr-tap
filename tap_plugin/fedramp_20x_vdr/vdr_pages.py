"""The producer of two bundles: `grift/vdr-pages.grift.json` (the Severity By Age and Most Open Findings pages) and
`grift/vdr-exceptions-page.grift.json` (the Exceptions In The VDR Report page).

Spec: specs/spec-fedramp-20x-vdr-v0.md (`req-fedramp-20x-vdr-page-severity-age`, `-page-open-findings`,
`-page-view-mode`, `-page-exception-acceptance`).

They are two bundles because the exceptions page mounts two panels that compliance_core's own `exception_pages`
bundle seeds (owner ruling 2026-12-18: this plugin depends on compliance_core, so its pages may use compliance_core's
panels, never the reverse). A grid seeded without that bundle can still take the two chart pages.

The bundle is data built here, as `report_pages.py` builds the report pages, so the pages, their panels, their
Searches and the edges that join them cannot drift apart. Every entity id comes from the bundle's `.ids.json` file, keyed
by a stable name; a key with no id there is an error, never a fresh id (mint one with `scripts/uuid7` and add it). A
test regenerates the bundle and compares it with the committed file.

    vdr_pages.render("pages"), vdr_pages.render("exceptions")    # the two files' contents, from this module
"""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path
from typing import Any

from .deadlines import CLASS_INPUTS
from .evaluations import PAIN_ORDER
from .searches.pages import DEVIATIONS, EXCEPTIONS_PAGE, FINDINGS_PAGE, SEVERITY_PAGE

VERSION = "v0.3.0"
#: The two bundles: file stem, batch name, what the batch says it is.
BUNDLES: dict[str, dict[str, str]] = {
    "pages": {
        "stem": "vdr-pages",
        "name": f"fedramp_20x_vdr exposure pages {VERSION}",
        "description": f"The Severity By Age page at {SEVERITY_PAGE} and the Most Open Findings page at {FINDINGS_PAGE}: two pages, eight panels and the six Searches that feed them, read through the runners in searches/pages.py. Produced by vdr_pages.py.",
    },
    "exceptions": {
        "stem": "vdr-exceptions-page",
        "name": f"fedramp_20x_vdr exceptions page {VERSION}",
        "description": f"The Exceptions In The VDR Report page at {EXCEPTIONS_PAGE}: one page, three panels of its own and two Searches, plus two count panels that compliance_core's exception_pages bundle seeds, mounted by their ids. Produced by vdr_pages.py.",
    },
}
#: compliance_core's own panels this plugin mounts on its exceptions page, by slug: the ids its `exception_pages`
#: bundle seeds from v0.9.10. A test checks each against the installed compliance_core.
COMPLIANCE_PANELS = {
    "compliance-exceptions-by-status": "01a28a28-d0e0-78c1-bbff-e155f014df82",
    "compliance-exceptions-attention": "01a28a28-d17f-7a1e-af09-41fae8f044d6",
}
EXCEPTION_HREF = "/compliance/exception?exception_id={data.exception_id}"
EXCEPTION_URL = "/compliance/exception?exception_id={exception_id}"
RUNNER = "tap_plugin.fedramp_20x_vdr.searches.pages"

STAT_CARDS = "tap_web/panels/stat_card_panel.html"
TABLE = "tap_web/panels/table_panel.html"
CHART = "tap_web/panels/chart.html"
HTML = "tap_web/panels/html.html"
TEXT = "tap_web/panels/text_panel.html"
WEB = {"tap.graph": "web"}
#: The component a row names, on core's object page; the slug before `--` is decorative.
COMPONENT_URL = "/object/{component_type}/component--{component_id}/"
COMPONENT_HREF = "/object/{data.component_type}/component--{data.component_id}/"
#: The ten components with the most open exposures are charted; the table below lists every one.
CHART_TOP = 10
#: One hue from light to dark for N0 to N5: a level is a classification, so it carries no good or bad tone.
LEVEL_COLOURS = {"N0": "#dbe4f0", "N1": "#b6c8e0", "N2": "#8ba9cf", "N3": "#5f88bb", "N4": "#3a659e", "N5": "#1e3a5f"}
#: A point's tone is its own deadline: none, inside it, past it.
STATE_COLOURS = ["#64748b", "#2f9e6b", "#c0392b"]
BAND_COLOUR = "#d9a400"
CLEAR = "rgba(0,0,0,0)"

_SELECTORS: dict[str, Any] = {
    "scheme": {"type": "string", "description": "The evaluation scheme whose PAIN is read, from the page address. Absent, the first scheme by name on the grid."},
    "fedramp_class": {"type": "string", "enum": ["", *CLASS_INPUTS], "description": "The FedRAMP class the deadlines are read for, a to d, from the page address. No default: absent, the page asks for one."},
    "deviations": {"type": "string", "enum": ["", *DEVIATIONS], "description": "show (the default) or hide: whether exposures covered by an exception are left out."},
}
#: Most Open Findings reads no deadline, so it takes no class.
_FINDINGS_SELECTORS = ("scheme", "deviations")


def _search(name: str, description: str, runner: str, selectors: tuple[str, ...] | None = None, **fixed: Any) -> dict[str, Any]:
    properties = {**{k: v for k, v in _SELECTORS.items() if selectors is None or k in selectors}, **{key: {"type": "string", "default": value, "description": f"Fixed for this Search: {value}."} for key, value in fixed.items()}}
    return {
        "name": name,
        "description": description,
        "search_type": "module",
        "root": "node",
        "definition": {"runner_key": f"{RUNNER}:{runner}"},
        "input_schema": {"type": "object", "properties": properties},
    }


SEARCHES: dict[str, dict[str, Any]] = {
    "search.mode.severity": _search("vdr — view mode, severity by age", "The scheme, class and deviations mode in force on the Severity By Age page, with a link to every other choice.", "vdr-view-mode", page=SEVERITY_PAGE),
    "search.mode.findings": _search("vdr — view mode, most open findings", "The scheme and deviations mode in force on the Most Open Findings page, with a link to every other choice.", "vdr-view-mode", _FINDINGS_SELECTORS, page=FINDINGS_PAGE),
    "search.ages.chart": _search("vdr — exposure ages", "Each level's deadline band, then every open exposure with an age: its level, its age in days and its own deadline.", "vdr-exposure-ages", view="chart"),
    "search.ages.summary": _search("vdr — exposure ages, counted", "Open exposures counted: plotted, past their deadline, not rated, with no detection time, and covered by an exception.", "vdr-exposure-ages", view="summary"),
    "search.components.chart": _search("vdr — open exposures by component", "Components by their open exposures, counted by PAIN level.", "vdr-open-by-component", _FINDINGS_SELECTORS, view="chart"),
    "search.components.table": _search("vdr — open exposures by component and owner kind", "Components by their open exposures, one row per owner kind, counted by PAIN level.", "vdr-open-by-component", _FINDINGS_SELECTORS, view="table"),
}

EXCEPTION_SEARCHES: dict[str, dict[str, Any]] = {
    "search.mode.exceptions": _search("vdr — view mode, exceptions", "The scheme in force on the Exceptions In The VDR Report page, with a link to every other scheme and to the other VDR pages.", "vdr-view-mode", ("scheme",), page=EXCEPTIONS_PAGE),
    "search.exceptions.accepted": _search("vdr — exceptions counted as accepted", "Each exception that covers an open exposure whole: whether the report counts its kind as an accepted vulnerability, and how many exposures it covers.", "vdr-exception-acceptance", ("scheme",)),
}

_MODE_HTML = {"field": "html", "features": ["text", "links"], "classes": ["tap-html-badge", "tap-html-muted", "tap-html-callout-note", "tap-html-callout-warning"], "hide_header": True}
_NUMBER = {"align": "right", "width": 80}


def _severity_chart() -> dict[str, Any]:
    band = {"type": "bar", "stack": "deadline", "silent": True, "barWidth": "62%", "tooltip": {"show": False}}
    return {
        "option": {
            "tooltip": {"trigger": "item"},
            "grid": {"left": 64, "right": 32, "top": 24, "bottom": 56},
            "xAxis": {"type": "value", "min": 0, "name": "Age in days since first detection", "nameLocation": "middle", "nameGap": 34, "splitLine": {"lineStyle": {"opacity": 0.35}}},
            "yAxis": {"type": "category", "data": list(PAIN_ORDER), "name": "PAIN", "splitLine": {"show": False}},
            "visualMap": [
                {"show": False, "type": "piecewise", "dimension": "state_n", "seriesIndex": 2, "pieces": [{"value": n, "color": colour} for n, colour in enumerate(STATE_COLOURS)]}
            ],
            "series": [
                {**band, "name": "Before the shortest deadline", "encode": {"x": "band_start_days", "y": "pain"}, "itemStyle": {"color": CLEAR}},
                {**band, "name": "Deadline band", "encode": {"x": "band_span_days", "y": "pain"}, "itemStyle": {"color": BAND_COLOUR, "opacity": 0.28}},
                {
                    "type": "scatter",
                    "name": "Open exposure",
                    "symbolSize": 12,
                    "encode": {"x": "age_days", "y": "pain", "tooltip": ["exposure", "component", "pain", "age_days", "deadline_days", "state"]},
                },
            ],
        },
        "types": {"age_days": "number", "band_start_days": "number", "band_span_days": "number", "state_n": "number"},
        "aria_label": "Open exposures by age in days and PAIN level, with each level's deadline band",
        "empty_text": "Nothing to plot.",
        "height": 440,
        "hide_header": False,
    }


def _findings_chart() -> dict[str, Any]:
    levels = list(reversed(PAIN_ORDER))
    return {
        "option": {
            "tooltip": {"trigger": "axis", "axisPointer": {"type": "shadow"}},
            "legend": {"data": levels, "top": 0},
            "grid": {"left": 180, "right": 36, "top": 36, "bottom": 24},
            "xAxis": {"type": "value", "minInterval": 1, "name": "Open exposures", "splitLine": {"lineStyle": {"opacity": 0.35}}},
            "yAxis": {"type": "category", "inverse": True},
            "series": [
                {"type": "bar", "name": level, "stack": "exposures", "barMaxWidth": 22, "encode": {"x": level.lower(), "y": "component"}, "itemStyle": {"color": LEVEL_COLOURS[level]}}
                for level in levels
            ],
        },
        "types": {**{level.lower(): "number" for level in PAIN_ORDER}, "total": "number"},
        "sort": {"field": "total", "order": "desc"},
        "limit": CHART_TOP,
        "aria_label": f"Open exposures by component and PAIN level, the {CHART_TOP} components with the most",
        "empty_text": "Nothing to chart.",
        "height": 380,
        "hide_header": False,
        "click": {"row_url_template": COMPONENT_URL},
    }


def _emptied(slug: str) -> dict[str, Any]:
    """A "How To Read This Page" panel with its text removed (owner's list, 2026-12-21, Issue# 144).

    WORKAROUND(unified-systems-com/tap#2131): the panel should not exist. A seeded bundle cannot take a panel off a
    page it seeded earlier: leaving the panel out fails the page's exact `page-panels` check against the edge already
    on the grid, and a `deletes` section is refused because the boot actor holds no `grid.delete`. So the panel stays
    mounted, last on its page, with no text and no header.
    """
    return {"search": None, "name": "How To Read This Page", "slug": slug, "description": "", "view": TEXT, "config": {"hide_header": True, "text": ""}}


def panels() -> dict[str, dict[str, Any]]:
    """Every panel by key: its node fields, and the key of the Search it reads (none for a text panel)."""
    card = {"title_field": "label", "value_field": "value", "value_formatter": "integer", "zero_tone": "muted", "hide_header": True, "max_cards": 6}
    tone = {"field": "key", "map": {"past-deadline": "bad", "not-rated": "warn", "no-detection-time": "muted"}, "default": "neutral"}
    return {
        "panel.severity.mode": {"search": "search.mode.severity", "name": "View", "slug": "vdr-severity-age-mode", "description": "", "view": HTML, "config": _MODE_HTML},
        "panel.severity.about": _emptied("vdr-severity-age-about"),
        "panel.severity.cards": {
            "search": "search.ages.summary",
            "name": "Open Exposures",
            "slug": "vdr-severity-age-cards",
            "description": "",
            "view": STAT_CARDS,
            "config": {**card, "tone": tone, "empty_text": "Nothing counted."},
        },
        "panel.severity.chart": {
            "search": "search.ages.chart",
            "name": "Severity By Age",
            "slug": "vdr-severity-age-chart",
            "description": "",
            "view": CHART,
            "config": _severity_chart(),
        },
        "panel.findings.mode": {"search": "search.mode.findings", "name": "View", "slug": "vdr-open-findings-mode", "description": "", "view": HTML, "config": _MODE_HTML},
        "panel.findings.about": _emptied("vdr-open-findings-about"),
        "panel.findings.chart": {
            "search": "search.components.chart",
            "name": "Most Open Findings",
            "slug": "vdr-open-findings-chart",
            "description": "",
            "view": CHART,
            "config": _findings_chart(),
        },
        "panel.findings.table": {
            "search": "search.components.table",
            "name": "Every Component",
            "slug": "vdr-open-findings-table",
            "description": "",
            "view": TABLE,
            "config": {
                "striped": True,
                "quick_filter": True,
                "default_page_size": 50,
                "initial_sort": [{"field": "total", "dir": "desc"}],
                "row_url_template": COMPONENT_URL,
                "columns": [
                    {"field": "component", "title": "Component", "widthGrow": 3, "formatter": "link", "formatter_params": {"href_template": COMPONENT_HREF, "external": False}},
                    {"field": "owner_kind", "title": "Owner kind", "width": 130},
                    *({"field": level.lower(), "title": level, **_NUMBER} for level in reversed(PAIN_ORDER)),
                    {"field": "not_rated", "title": "Not rated", "align": "right", "width": 100},
                    {"field": "total", "title": "Total", "align": "right", "width": 90},
                ],
            },
        },
    }


def exception_panels() -> dict[str, dict[str, Any]]:
    """The exceptions page's own panels. compliance_core's two are mounted by id and are not nodes of this bundle."""
    return {
        "panel.exceptions.mode": {
            "search": "search.mode.exceptions",
            "name": "View",
            "slug": "vdr-exceptions-mode",
            "description": "",
            "view": HTML,
            "config": _MODE_HTML,
        },
        "panel.exceptions.about": _emptied("vdr-exceptions-about"),
        "panel.exceptions.accepted": {
            "search": "search.exceptions.accepted",
            "name": "Exceptions That Cover An Open Exposure",
            "slug": "vdr-exceptions-accepted",
            "description": "",
            "view": TABLE,
            "config": {
                "striped": True,
                "quick_filter": True,
                "default_page_size": 50,
                "initial_sort": [{"field": "exposures_covered", "dir": "desc"}],
                "row_url_template": EXCEPTION_URL,
                "columns": [
                    {"field": "name", "title": "Exception", "widthGrow": 3, "formatter": "link", "formatter_params": {"href_template": EXCEPTION_HREF, "external": False}},
                    {"field": "kind", "title": "Kind", "width": 210, "empty_text": "not stated"},
                    {"field": "counted", "title": "Counted as accepted", "width": 190, "formatter": "toneBadge", "formatter_params": {"tones": {"no": "muted"}}},
                    {"field": "exposures_covered", "title": "Open exposures covered", "align": "right", "width": 200, "empty_text": "no scheme"},
                ],
            },
        },
    }


def exception_pages() -> list[dict[str, Any]]:
    """The exceptions page. A panel key that is one of compliance_core's slugs is mounted by that panel's id."""
    return [
        {
            "key": "page.exceptions",
            "name": "Exceptions In The VDR Report",
            "slug": EXCEPTIONS_PAGE,
            "description": "",
            "nav_weight": 72,
            "panels": ["panel.exceptions.mode", "panel.exceptions.accepted", "compliance-exceptions-by-status", "compliance-exceptions-attention", "panel.exceptions.about"],
        }
    ]


def pages() -> list[dict[str, Any]]:
    """The two pages: each a list of full-width bands, top to bottom, naming the panel in each."""
    return [
        {
            "key": "page.severity",
            "name": "Severity By Age",
            "slug": SEVERITY_PAGE,
            "description": "",
            "nav_weight": 70,
            "panels": ["panel.severity.mode", "panel.severity.cards", "panel.severity.chart", "panel.severity.about"],
        },
        {
            "key": "page.findings",
            "name": "Most Open Findings",
            "slug": FINDINGS_PAGE,
            "description": "",
            "nav_weight": 71,
            "panels": ["panel.findings.mode", "panel.findings.chart", "panel.findings.table", "panel.findings.about"],
        },
    ]


def _parts(bundle: str) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], list[dict[str, Any]]]:
    """A bundle's Searches, its own panels and its pages."""
    if bundle == "pages":
        return SEARCHES, panels(), pages()
    if bundle == "exceptions":
        return EXCEPTION_SEARCHES, exception_panels(), exception_pages()
    raise KeyError(f"no bundle {bundle!r}; expected one of {', '.join(BUNDLES)}")


def keys(bundle: str = "pages") -> list[str]:
    """Every stable key the bundle needs an id for, in bundle order."""
    searches, own_panels, page_list = _parts(bundle)
    out = ["batch", *searches]
    for key, panel in own_panels.items():
        out += [key, *([f"{key}/USES_SEARCH"] if panel["search"] else [])]
    for page in page_list:
        out += [page["key"], *(f"{page['key']}/{panel}" for panel in page["panels"])]
    return out


def _ids(bundle: str) -> dict[str, str]:
    return json.loads(resources.files("tap_plugin.fedramp_20x_vdr").joinpath(f"grift/{BUNDLES[bundle]['stem']}.ids.json").read_text())


def build(bundle: str = "pages") -> dict[str, Any]:
    searches, all_panels, page_list = _parts(bundle)
    about = BUNDLES[bundle]
    ids = _ids(bundle)
    missing = [key for key in keys(bundle) if key not in ids]
    if missing:
        raise KeyError(f"no id in grift/{about['stem']}.ids.json for {', '.join(missing)}; mint one with scripts/uuid7 and add it")
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    for key, search in searches.items():
        nodes.append({"entity": {"entity_id": ids[key], "entity_type": "search", "name": search["name"], "dimensions": {}}, "node": search})
    for key, panel in all_panels.items():
        node = {k: panel[k] for k in ("name", "slug", "description", "view")} | {"editor_view": "", "config": panel["config"]}
        nodes.append({"entity": {"entity_id": ids[key], "entity_type": "panel", "name": panel["name"], "dimensions": WEB}, "node": node})
        if panel["search"]:
            edges.append(
                {
                    "entity": {"entity_id": ids[f"{key}/USES_SEARCH"], "entity_type": "edge", "name": f"{panel['slug']} USES_SEARCH {searches[panel['search']]['name']}", "dimensions": {}},
                    "edge": {"from_entity_id": ids[key], "to_entity_id": ids[panel["search"]], "edge_type": "USES_SEARCH", "properties": {}},
                }
            )
    for page in page_list:
        # A panel of this bundle is named by its key; one of compliance_core's by its slug, and mounted by its id.
        mounted = [(panel, all_panels[panel]["slug"], ids[panel]) if panel in all_panels else (panel, panel, COMPLIANCE_PANELS[panel]) for panel in page["panels"]]
        columns = {
            f"col-{n}": {"width": "12fr", "band": n, "rows": {"row-1": {"panel-id": slug, "height": "auto"}}}
            for n, (_panel, slug, _id) in enumerate(mounted, 1)
        }
        node = {k: page[k] for k in ("name", "slug", "description")} | {"layout": {"columns": columns}, "nav_weight": page["nav_weight"]}
        nodes.append({"entity": {"entity_id": ids[page["key"]], "entity_type": "page", "name": page["name"], "dimensions": WEB}, "node": node})
        for panel, slug, panel_id in mounted:
            edges.append(
                {
                    "entity": {"entity_id": ids[f"{page['key']}/{panel}"], "entity_type": "edge", "name": f"{page['name']} USES_PANEL {slug}", "dimensions": {}},
                    "edge": {
                        "from_entity_id": ids[page["key"]],
                        "to_entity_id": panel_id,
                        "edge_type": "USES_PANEL",
                        "properties": {"hotlink": {"model": "page", "spec": "page-panels", "value": slug}},
                    },
                }
            )
    return {
        "metadata": {
            "grift_version": "1",
            "spine_version": 2,
            "type_versions": {"USES_PANEL": 1, "USES_SEARCH": 1, "batch": 2, "page": 1, "panel": 1, "search": 1},
        },
        "_reserved": {},
        "batches": [
            {
                "batch_entity": {"entity_id": ids["batch"], "entity_type": "batch", "name": about["name"], "dimensions": {}},
                "batch_node": {"source": f"tap_plugin.fedramp_20x_vdr.grift.{about['stem']}", "name": about["name"], "description": about["description"]},
                "nodes": nodes,
                "edges": edges,
            }
        ],
    }


def render(bundle: str = "pages") -> str:
    return json.dumps(build(bundle), indent=2, ensure_ascii=False) + "\n"


if __name__ == "__main__":  # pragma: no cover - the developer's regenerate step
    for _bundle, _about in BUNDLES.items():
        Path(__file__).with_name("grift").joinpath(f"{_about['stem']}.grift.json").write_text(render(_bundle))
