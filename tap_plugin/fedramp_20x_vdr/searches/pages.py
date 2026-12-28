"""The rows behind the Severity By Age, Most Open Findings and Exceptions In The VDR Report pages, as `module` Search runners
(`req-fedramp-20x-vdr-page-severity-age`, `-page-open-findings`, `-page-view-mode`, `-page-exception-acceptance`).

All four read what the other Searches of this plugin read (`clocks._open_exposures`, `backed_factors`,
`deadline_hours`) and the report's own exception test (`report.grid.covering_exceptions`); none writes, and no rule is
restated here.

**The selectors.** ``scheme``, when absent, is the first scheme by name among those with an evaluation on the grid
(owner ruling 2026-12-27, which replaces the no-default ruling of 2026-12-18 for the scheme), and `vdr-view-mode`
shows which one is in force. ``fedramp_class`` has no default: Severity By Age, the one page that reads a deadline,
returns no rows until a class is given and `vdr-view-mode` says to choose one. Most Open Findings and the exceptions
page read no deadline and take no class.

**Every row.** ``max_results`` has no default and no ceiling: absent, a runner returns every row (owner ruling
2026-12-27). Given, it is a positive integer and the envelope says how many rows it left out.

**Deviations.** ``deviations`` is ``show`` (the default) or ``hide``. An open exposure is a deviation when at least one
exception covers every finding still open in it, by compliance_core's coverage rule unchanged: the exception is
active, granted and unexpired, and its instance held on a check inside the exception's own window. A falsified
instance, one never checked, or a check older than the window hides nothing. ``hide`` leaves those exposures out of
the points, the bars and the table; the summary always says how many there are, in either mode.

**Each exposure's own deadline.** The level is the scheme's method-backed PAIN, or N5 when the scheme has not rated
the exposure (the plugin's worst-case rule, said on the row as ``rated: false``). The column is `exposure_column` over
the two analysis resolutions, an unknown reading as the worst case. The hours are `deadline_hours` for the class,
level and column, and the clock starts at the earliest ``first_detected_at`` among the exposure's findings. N0 and
N1 have no deadline. An exposure with no detection time has no age and is counted, not plotted.

``vdr-exposure-ages`` inputs: ``scheme``, ``fedramp_class``, ``deviations``, ``view`` (default ``chart``), ``now``,
``max_results``.

- ``chart``: band rows then point rows, for one chart. A band row (``kind: band``) per level N2 to N5: ``pain``,
  ``band_start_days`` and ``band_end_days`` (the shortest and the longest deadline of that level for the class,
  across the three columns) and ``band_span_days``. A point row (``kind: point``) per plotted exposure:
  ``exposure_id``, ``exposure``, ``component``, ``owner_kind``, ``owner``, ``pain``, ``rated``, ``column``,
  ``age_days``, ``deadline_days`` (null for N0 and N1), ``state`` (``past deadline``, ``within deadline`` or
  ``no deadline``) and ``state_n`` (2, 1, 0), ``deviation``.
- ``summary``: the cards. ``key``, ``label``, ``value``, ``detail``.

``vdr-open-by-component`` inputs: the same without ``fedramp_class``, with ``view`` ``chart`` (default; one row per component: ``component_id``,
``component_type``, ``component``, ``n0`` to ``n5``, ``total``, ``not_rated``) or ``table`` (one row per component and owner kind,
with ``owner_kind`` added). An exposure that names several components counts once under each.

``vdr-view-mode`` inputs: ``page`` (one of the three page addresses), ``scheme``, ``fedramp_class``, ``deviations``. One
row whose ``html`` states the selectors that page reads (all three on Severity By Age, the scheme and deviations on
Most Open Findings, the scheme alone on the exceptions page), links to every other choice, and links to the other VDR pages with the choices carried over; the
html panel cleans it. The schemes offered are those with at least one evaluation on the grid.

``vdr-exception-acceptance`` inputs: ``exception_id`` (optional), ``scheme``, ``now``, ``max_results``. One row per
live exception that covers at least one open exposure whole: ``exception_id``, ``name``, ``kind``,
``counts_as_accepted`` (its kind is one the report counts as an accepted vulnerability), ``counted`` (``yes`` or
``no``), ``exposures_covered``. With ``exception_id``, only that exception, and a row of zeros when it covers none.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
from html import escape
from typing import Any
from urllib.parse import urlencode
from uuid import UUID

from tap_plugin.compliance_core.models.compliance_exception import ComplianceException
from tap_plugin.compliance_core.models.compliance_finding import ComplianceFinding

from tap_grid.gryphon import read_scope
from tap_grid.models import Search

from ..deadlines import CLASSES, deadline_hours, fedramp_class_of
from ..evaluations import PAIN_ORDER, backed_factors
from ..exposures import AFFECTS_EDGE, EXPOSES_EDGE
from ..levels import COLUMNS, LEVELS, exposure_column
from ..models.vdr_evaluation import VdrEvaluation
from ..report.grid import covering_exceptions
from ..report.records import _ACCEPTING_KINDS
from .clocks import WORST_PAIN, _envelope, _now, _open_exposures

SEVERITY_PAGE = "/vdr/severity-by-age"
FINDINGS_PAGE = "/vdr/most-open-findings"
EXCEPTIONS_PAGE = "/vdr/exceptions"
#: Each page, its name in a link, and the selectors it reads: only Severity By Age reads a deadline, so only it
#: takes a class; the exceptions page hides nothing.
PAGE_SELECTORS: dict[str, tuple[str, tuple[str, ...]]] = {
    SEVERITY_PAGE: ("Severity by age", ("scheme", "fedramp_class", "deviations")),
    FINDINGS_PAGE: ("Most open findings", ("scheme", "deviations")),
    EXCEPTIONS_PAGE: ("Exceptions in the VDR report", ("scheme",)),
}
PAGES = tuple(PAGE_SELECTORS)
DEVIATIONS = ("show", "hide")
AGE_VIEWS = ("chart", "summary")
COMPONENT_VIEWS = ("chart", "table")
STATES = ("no deadline", "within deadline", "past deadline")  # state_n is the index
_SELECTORS = frozenset({"scheme", "fedramp_class", "deviations"})
_DATA_INPUTS = _SELECTORS | {"view", "now", "max_results"}
_COMPONENT_INPUTS = _DATA_INPUTS - {"fedramp_class"}


def _known(inputs: dict[str, Any], allowed: frozenset[str]) -> None:
    unknown = sorted(set(inputs) - allowed)
    if unknown:
        raise ValueError(f"unknown input {', '.join(unknown)}; this runner reads {', '.join(sorted(allowed))}")


def _selectors(inputs: dict[str, Any]) -> tuple[str | None, str | None, str]:
    """``(scheme, fedramp_class, deviations)`` as given. An absent or empty scheme or class is None; `_scheme` then
    names the scheme in force, and a class is never defaulted."""
    scheme = inputs.get("scheme") or None
    if scheme is not None and not isinstance(scheme, str):
        raise ValueError("scheme must be a string: the evaluation scheme to read")
    raw = inputs.get("fedramp_class") or None
    fedramp_class = fedramp_class_of(raw) if raw is not None else None
    if fedramp_class is not None and fedramp_class not in CLASSES:
        raise ValueError(f"fedramp_class must be one of {', '.join(CLASSES)} (upper case accepted)")
    deviations = inputs.get("deviations") or DEVIATIONS[0]
    if deviations not in DEVIATIONS:
        raise ValueError(f"deviations must be one of {', '.join(DEVIATIONS)}")
    return scheme, fedramp_class, deviations  # type: ignore[return-value]


def _view(inputs: dict[str, Any], allowed: tuple[str, ...]) -> str:
    view = inputs.get("view") or allowed[0]
    if view not in allowed:
        raise ValueError(f"view must be one of {', '.join(allowed)}")
    return view


def _limit(inputs: dict[str, Any]) -> int | None:
    """The most rows to return, or None for every row: ``max_results`` has no default and no ceiling."""
    limit = inputs.get("max_results")
    if limit is None:
        return None
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("max_results must be a positive integer; leave it out for every row")
    return limit


def _rows(everything: list[dict[str, Any]], limit: int | None) -> dict[str, Any]:
    return _envelope(everything, len(everything) if limit is None else limit)


def _schemes(*, db_alias: str) -> list[str]:
    """The schemes with at least one evaluation on the grid, by name."""
    relation = read_scope.node_relation(read_scope.DEFAULT_SCOPE, VdrEvaluation, db_alias=db_alias)
    return sorted({s for s in relation.values_list("scheme", flat=True) if s})


def _scheme(chosen: str | None, *, db_alias: str) -> str | None:
    """The scheme in force: the one chosen, else the first by name on the grid, else None when the grid has none."""
    if chosen is not None:
        return chosen
    schemes = _schemes(db_alias=db_alias)
    return schemes[0] if schemes else None


def _exposures(scheme: str, fedramp_class: str | None, now: datetime, *, db_alias: str) -> list[dict[str, Any]]:
    """Every live open exposure under ``scheme`` with what the pages show of it. ``fedramp_class`` None computes no
    deadline (the acceptance view needs none)."""
    opened = _open_exposures(scheme, db_alias=db_alias)
    if not opened:
        return []
    ids = [e["exposure_id"] for e in opened]
    backed = backed_factors(ids, scheme=scheme, db_alias=db_alias)
    scope = read_scope.DEFAULT_SCOPE
    findings_of: dict[str, set[str]] = defaultdict(set)
    components_of: dict[str, set[str]] = defaultdict(set)
    for exposure, target, edge_type in (
        read_scope.edge_relation(scope, db_alias=db_alias)
        .filter(edge_type__in=[EXPOSES_EDGE, AFFECTS_EDGE], from_entity_id__in=ids)
        .values_list("from_entity_id", "to_entity_id", "edge_type")
    ):
        (findings_of if edge_type == EXPOSES_EDGE else components_of)[str(exposure)].add(str(target))
    every_finding = sorted({f for fs in findings_of.values() for f in fs})
    open_findings = {
        str(pk)
        for pk in read_scope.node_relation(scope, ComplianceFinding, db_alias=db_alias)
        .filter(entity_id__in=every_finding, status="open")
        .values_list("entity_id", flat=True)
    }
    covering = covering_exceptions(open_findings, now, db_alias=db_alias)
    components = {
        str(pk): (name or "", entity_type)
        for pk, name, entity_type in read_scope.node_relation(scope, None, db_alias=db_alias)
        .filter(pk__in=sorted({c for cs in components_of.values() for c in cs}))
        .values_list("pk", "name", "entity_type")
    }
    hours: dict[tuple[str, str], int | None] = {}
    out = []
    for e in opened:
        exposure_id = e["exposure_id"]
        factors = backed[exposure_id]
        pain = factors["pain"] or WORST_PAIN
        column = exposure_column(factors["likely_exploitable"], factors["internet_reachable"])
        detected = e["finding"].first_detected_at
        own_hours = None
        if fedramp_class is not None and pain in LEVELS:  # N0 is below the published levels: no timeframe exists
            if (pain, column) not in hours:
                hours[(pain, column)] = deadline_hours(fedramp_class, pain, column, db_alias=db_alias)
            own_hours = hours[(pain, column)]
        if own_hours is None:
            state = 0
        else:
            state = 2 if detected is not None and detected + timedelta(hours=own_hours) < now else 1
        # The report's test: an exception counts for the exposure only when it covers every finding still open in it.
        still_open = sorted(findings_of[exposure_id] & open_findings)
        covered_by = set.intersection(*(covering.get(f, set()) for f in still_open)) if still_open else set()
        out.append(
            {
                "exposure_id": exposure_id,
                "exposure": e["exposure"].get_name(),
                "component": e["component"],
                "components": sorted((c, *components[c]) for c in components_of[exposure_id] if c in components),
                "owner_kind": e["exposure"].owner_kind,
                "owner": e["owner"],
                "pain": pain,
                "rated": factors["pain"] is not None,
                "column": column,
                "first_detected_at": detected,
                "age_days": round((now - detected) / timedelta(days=1), 1) if detected is not None else None,
                "deadline_days": round(own_hours / 24, 1) if own_hours is not None else None,
                "state_n": state,
                "state": STATES[state],
                "covered_by": sorted(covered_by),
                "deviation": bool(covered_by),
            }
        )
    return out


def _shown(exposures: list[dict[str, Any]], deviations: str) -> list[dict[str, Any]]:
    return [x for x in exposures if not (deviations == "hide" and x["deviation"])]


def _bands(fedramp_class: str, *, db_alias: str) -> list[dict[str, Any]]:
    """One row per level that has a deadline: the shortest and the longest of its three columns, in days."""
    rows = []
    for level in LEVELS[1:]:
        days = sorted(h / 24 for column in COLUMNS if (h := deadline_hours(fedramp_class, level, column, db_alias=db_alias)) is not None)
        rows.append(
            {
                "kind": "band",
                "pain": level,
                "band_start_days": round(days[0], 1),
                "band_end_days": round(days[-1], 1),
                "band_span_days": round(days[-1] - days[0], 1),
            }
        )
    return rows


def vdr_exposure_ages(search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """Open exposures by age in days and PAIN level, with each level's deadline band, or the cards that count them.

    req-fedramp-20x-vdr-page-severity-age
    """
    _known(inputs, _DATA_INPUTS)
    scheme, fedramp_class, deviations = _selectors(inputs)
    view, limit, now = _view(inputs, AGE_VIEWS), _limit(inputs), _now(inputs.get("now"))
    scheme = _scheme(scheme, db_alias=db_alias)
    if scheme is None or fedramp_class is None:
        return _rows([], limit)
    exposures = _exposures(scheme, fedramp_class, now, db_alias=db_alias)
    shown = _shown(exposures, deviations)
    plotted = [x for x in shown if x["age_days"] is not None]
    if view == "chart":
        points = [
            {"kind": "point", **{k: v for k, v in x.items() if k not in ("components", "first_detected_at", "covered_by")}}
            for x in sorted(plotted, key=lambda x: (-x["state_n"], -x["age_days"], x["exposure_id"]))
        ]
        return _rows([*_bands(fedramp_class, db_alias=db_alias), *points], limit)
    deviation_count = sum(1 for x in exposures if x["deviation"])
    undetected = sum(1 for x in shown if x["age_days"] is None)
    unrated = sum(1 for x in plotted if not x["rated"])
    return _rows(
        [
            {"key": "open", "label": "Open exposures", "value": len(exposures), "detail": f"every open exposure, under scheme {scheme}"},
            {"key": "plotted", "label": "Plotted", "value": len(plotted), "detail": "one point each, by age and level"},
            {
                "key": "past-deadline",
                "label": "Past their deadline",
                "value": sum(1 for x in plotted if x["state_n"] == 2),
                "detail": f"older than their own deadline for class {fedramp_class.upper()}",
            },
            {
                "key": "not-rated",
                "label": "Not rated",
                "value": unrated,
                "detail": f"not rated by the scheme: plotted at {WORST_PAIN}, the worst case",
            },
            {
                "key": "no-detection-time",
                "label": "No detection time",
                "value": undetected,
                "detail": "no age can be worked out, so not plotted",
            },
            {
                "key": "deviations",
                "label": "Covered by an exception",
                "value": deviation_count,
                "detail": "hidden from the chart" if deviations == "hide" else "shown in the chart",
            },
        ],
        limit,
    )


def vdr_open_by_component(search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """Components ranked by their open exposures, counted by PAIN level; per owner kind in the ``table`` view.

    req-fedramp-20x-vdr-page-open-findings
    """
    _known(inputs, _COMPONENT_INPUTS)
    scheme, _class, deviations = _selectors(inputs)
    view, limit, now = _view(inputs, COMPONENT_VIEWS), _limit(inputs), _now(inputs.get("now"))
    scheme = _scheme(scheme, db_alias=db_alias)
    if scheme is None:
        return _rows([], limit)
    counts: dict[tuple[str, ...], dict[str, Any]] = {}
    for x in _shown(_exposures(scheme, None, now, db_alias=db_alias), deviations):
        for component_id, name, entity_type in x["components"]:
            key = (component_id, x["owner_kind"]) if view == "table" else (component_id,)
            row = counts.setdefault(
                key,
                {
                    "component_id": component_id,
                    "component_type": entity_type,
                    "component": name,
                    **({"owner_kind": x["owner_kind"]} if view == "table" else {}),
                    **{level.lower(): 0 for level in PAIN_ORDER},
                    "total": 0,
                    "not_rated": 0,
                },
            )
            row[x["pain"].lower()] += 1
            row["total"] += 1
            row["not_rated"] += 0 if x["rated"] else 1
    rows = sorted(counts.values(), key=lambda r: (-r["total"], *(-r[level.lower()] for level in reversed(PAIN_ORDER)), r["component"], r["component_id"], r.get("owner_kind", "")))
    return _rows(rows, limit)


def _choice(label: str, href: str, current: bool) -> str:
    """One selectable value: the current one is a badge, every other a link."""
    if current:
        return f'<strong class="tap-html-badge">{escape(label)}</strong>'
    return f'<a href="{escape(href, quote=True)}">{escape(label)}</a>'


def vdr_view_mode(search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """One row: the scheme, class and deviations mode in force, as markup that links to every other choice.

    req-fedramp-20x-vdr-page-view-mode
    """
    _known(inputs, _SELECTORS | {"page"})
    page = inputs.get("page")
    if page not in PAGES:
        raise ValueError(f"page must be one of {', '.join(PAGES)}")
    given, fedramp_class, deviations = _selectors(inputs)
    schemes = _schemes(db_alias=db_alias)
    scheme = given if given is not None else (schemes[0] if schemes else None)
    chosen = {"scheme": scheme, "fedramp_class": fedramp_class, "deviations": deviations}
    reads = PAGE_SELECTORS[page][1]

    def link(to: str = page, **change: str) -> str:
        """The address of a page with one choice changed and the rest kept; a page is given only what it reads."""
        params = {key: value for key, value in {**chosen, **change}.items() if value and key in PAGE_SELECTORS[to][1]}
        return f"{to}?{urlencode(params)}" if params else to

    offered = sorted(set(schemes) | ({scheme} if scheme else set()))
    scheme_choices = " ".join(_choice(s, link(scheme=s), s == scheme) for s in offered)
    parts = []
    if not schemes:
        parts.append('<p class="tap-html-callout-warning">No evaluation is on this grid yet, so there is no scheme to choose. A method plugin writes them.</p>')
    elif scheme is not None and scheme not in schemes:
        parts.append(f'<p class="tap-html-callout-warning">No evaluation on this grid has the scheme {escape(scheme)}.</p>')
    if "fedramp_class" in reads and fedramp_class is None:
        parts.append('<p class="tap-html-callout-note">Choose a FedRAMP class to see this page.</p>')
    parts.append(f"<p>Scheme: {scheme_choices or '<span class=\"tap-html-muted\">none on this grid</span>'}</p>")
    if "fedramp_class" in reads:
        class_choices = " ".join(_choice(c.upper(), link(fedramp_class=c), c == fedramp_class) for c in CLASSES)
        parts.append(f"<p>FedRAMP class: {class_choices}</p>")
    if "deviations" in reads:
        if deviations == "show":
            mode = "Showing every open exposure, including those covered by an exception."
            other = _choice("Hide exposures covered by an exception", link(deviations="hide"), False)
        else:
            mode = "Hiding exposures covered by an active, unexpired exception whose last check held."
            other = _choice("Show every open exposure", link(deviations="show"), False)
        parts.append(f"<p>Deviations: <strong>{escape(mode)}</strong> {other}</p>")
    others = " · ".join(_choice(label, link(to), False) for to, (label, _reads) in PAGE_SELECTORS.items() if to != page)
    parts.append(f'<p class="tap-html-muted">Other VDR pages: {others}</p>')
    row = {
        "page": page,
        "scheme": scheme,
        "scheme_defaulted": given is None and scheme is not None,
        "fedramp_class": fedramp_class,
        "deviations": deviations,
        "schemes": schemes,
        "html": "".join(parts),
    }
    return _envelope([row], 1)


def vdr_exception_acceptance(search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """Which exceptions the VDR report counts as accepted vulnerabilities, and how many open exposures each covers whole.

    req-fedramp-20x-vdr-page-exception-acceptance
    """
    _known(inputs, frozenset({"exception_id", "scheme", "now", "max_results"}))
    scheme, _class, _mode = _selectors({"scheme": inputs.get("scheme")})
    limit, now = _limit(inputs), _now(inputs.get("now"))
    scheme = _scheme(scheme, db_alias=db_alias)
    only = inputs.get("exception_id") or None
    if only is not None:
        try:
            only = str(UUID(only)) if isinstance(only, str) else ""
        except ValueError:
            only = ""  # not an id names no exception
        if not only:
            return _rows([], limit)
    covered: dict[str, int] = defaultdict(int)
    if scheme is not None:
        for x in _exposures(scheme, None, now, db_alias=db_alias):
            for exception_id in x["covered_by"]:
                covered[exception_id] += 1
    relation = read_scope.node_relation(read_scope.DEFAULT_SCOPE, ComplianceException, db_alias=db_alias)
    wanted = [only] if only is not None else sorted(covered)
    rows = []
    for exception in relation.filter(entity_id__in=wanted):
        exception_id = str(exception.entity_id)
        accepting = exception.kind in _ACCEPTING_KINDS
        rows.append(
            {
                "exception_id": exception_id,
                "name": exception.name,
                "kind": exception.kind,
                "counts_as_accepted": accepting,
                "counted": "yes" if accepting else "no",
                "exposures_covered": covered.get(exception_id, 0) if scheme is not None else None,
                "scheme": scheme,
            }
        )
    rows.sort(key=lambda r: (-(r["exposures_covered"] or 0), r["name"], r["exception_id"]))
    return _rows(rows, limit)
