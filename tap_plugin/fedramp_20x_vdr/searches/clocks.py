"""The deadline and incident Searches, as `module` Search runners (`req-fedramp-20x-vdr-deadlines`, `-incidents`).

Both read every open exposure and join the named scheme's evaluation of it, if any (George, Q200): an exposure no method has
reached is a row at the worst case, never missing. They compute on read: no deadline, overdue flag or effective factor is
stored. Every row is one open exposure (`req-fedramp-20x-vdr-deadlines-8`): it names the finding, the component, the owner
and the container, by reference and by name, and the scheme's evaluation (`evaluation_id`, null when there is none). ``entity_id``, a finding id, limits a Search to that finding's exposures (`-deadlines-7`). Reads go through
`tap_grid.gryphon.read_scope` with the caller's `db_alias`; neither runner writes.

`vdr-deadlines` takes a ``view`` and returns one row per open exposure in it. The deadline is the v0 *bound*
(`req-fedramp-20x-vdr-effective`): it counts from the finding's `first_detected_at` for every exposure, evaluated or not, and
applies the worst-case remediation row (the class, N5, `lev_irv`), so it is never later than the exact deadline. A finding whose
`first_detected_at` is null has no deadline; it appears only in ``detection_unobserved``.

`vdr-incidents` takes a ``view`` of ``internet_reachable`` (VER-TFR-IRI) or ``non_internet_reachable`` (VER-TFR-NRI). Each
factor is `backed_factors`'s: the two flags are the analysis resolutions, and PAIN is the scheme's method-backed level; an
unbacked value reads as the worst case, so it cannot take an exposure out of a Search. A backed PAIN places the exposure
(`req-fedramp-20x-vdr-method-5`), an unbacked one reads as N5. The test is applied inside the one runner,
so a page never has to show two Searches to get the right answer (`req-fedramp-20x-vdr-incidents-6`).

The class is the input ``fedramp_class`` (default ``d``) and every row says it was assumed. The input ``scheme`` is required
and has no default (George, Q198): a run without it is refused, naming the input.

``max_results`` (1 to 5000, default 1000) bounds the answer and not the work: every open exposure is read and
computed before the rows are cut, as in `vdr-reach`, and what was left out is reported in ``warnings`` and ``info.total_rows``.
The deadline views are ordered earliest deadline first, so the cut drops the least urgent rows; ``now`` is the comparison
instant and exists so a result can be reproduced, so a page should not bind it.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from tap_plugin.compliance_core.models.compliance_finding import ComplianceFinding

from tap_grid.gryphon import read_scope
from tap_grid.models import Search

from ..deadlines import CLASS_INPUTS, CLASSES, acceptance_hours, deadline_hours, evaluation_hours, fedramp_class_of
from ..evaluations import EVALUATES_EDGE, backed_factors
from ..exposures import AFFECTS_EDGE, EXPOSES_EDGE, OWNED_BY_EDGE, OWNED_BY_HOST_EDGE, RUNS_IN_EDGE
from ..levels import COLUMN_LEV_IRV, LEVELS
from ..models.vdr_evaluation import VdrEvaluation
from ..models.vdr_exposure import VdrExposure

WORST_PAIN = LEVELS[-1]
DEADLINE_VIEWS = (
    "evaluation_overdue",
    "remediation_due",
    "remediation_overdue",
    "acceptance_reached",
    "evaluated",
    "detection_unobserved",
)
INCIDENT_VIEWS = ("internet_reachable", "non_internet_reachable")
DEFAULT_MAX_RESULTS = 1000
MAX_RESULTS = 5000

_COMMON: dict[str, Any] = {
    "fedramp_class": {"type": "string", "enum": list(CLASS_INPUTS), "default": "d", "description": "Assumed system class, a to d; upper case is accepted and read as lower case."},
    "scheme": {"type": "string", "minLength": 1, "description": "Evaluation scheme to read. Required: there is no default."},
    "max_results": {"type": "integer", "minimum": 1, "maximum": MAX_RESULTS, "default": DEFAULT_MAX_RESULTS},
}
_ENTITY: dict[str, Any] = {"type": "string", "minLength": 1, "description": "Only this finding's exposures."}
DEADLINES_INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "entity_id": _ENTITY,
        "view": {"type": "string", "enum": list(DEADLINE_VIEWS), "default": "remediation_due"},
        "now": {"type": "string", "format": "date-time", "description": "The instant to compare with; default is the present."},
        **_COMMON,
    },
    "required": ["scheme"],
}
INCIDENTS_INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "view": {"type": "string", "enum": list(INCIDENT_VIEWS), "default": "internet_reachable"},
        "entity_id": _ENTITY,
        **_COMMON,
    },
    "required": ["scheme"],
}


def _inputs(schema: dict[str, Any], inputs: dict[str, Any]) -> dict[str, Any]:
    props = schema["properties"]
    unknown = sorted(set(inputs) - set(props))
    if unknown:
        raise ValueError(f"unknown input {', '.join(unknown)}")
    merged = {key: sub["default"] for key, sub in props.items() if "default" in sub}
    merged.update({k: v for k, v in inputs.items() if v is not None})
    if merged["view"] not in props["view"]["enum"]:
        raise ValueError(f"view must be one of {', '.join(props['view']['enum'])}")
    merged["fedramp_class"] = fedramp_class_of(merged["fedramp_class"])  # Q209c: upper case reads as lower
    if merged["fedramp_class"] not in CLASSES:
        raise ValueError(f"fedramp_class must be one of {', '.join(CLASSES)} (upper case accepted)")
    if "scheme" not in merged:
        raise ValueError("scheme is required: name the evaluation scheme to read (there is no default)")
    if not isinstance(merged["scheme"], str) or not merged["scheme"]:
        raise ValueError("scheme must be a non-empty string")
    if merged.get("entity_id") is not None and (not isinstance(merged["entity_id"], str) or not merged["entity_id"]):
        raise ValueError("entity_id must be a non-empty string")
    limit = merged["max_results"]
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_RESULTS:
        raise ValueError(f"max_results must be an integer from 1 to {MAX_RESULTS}")
    return merged


def _now(value: Any) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if not isinstance(value, str):
        raise ValueError("now must be an ISO 8601 date-time string")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise ValueError("now must be an ISO 8601 date-time string") from None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _open_exposures(scheme: str, *, db_alias: str, finding_id: str | None = None) -> list[dict[str, Any]]:
    """Every live open exposure (only `finding_id`'s when given), each with the scheme's evaluation of it or none, ordered
    by the exposure's key (Q200: the open exposures are the roster, never the evaluations)."""
    scope = read_scope.DEFAULT_SCOPE
    exposures = {
        str(row.entity_id): row for row in read_scope.node_relation(scope, VdrExposure, db_alias=db_alias).filter(status="open")
    }
    if not exposures:
        return []
    edges = read_scope.edge_relation(scope, db_alias=db_alias)
    evaluation_of: dict[str, str] = {}
    pairs = list(
        edges.filter(edge_type=EVALUATES_EDGE, to_entity_id__in=sorted(exposures)).values_list("from_entity_id", "to_entity_id")
    )
    evaluations = (
        {
            str(row.entity_id): row
            for row in read_scope.node_relation(scope, VdrEvaluation, db_alias=db_alias).filter(
                entity_id__in=sorted({str(e) for e, _x in pairs}), scheme=scheme
            )
        }
        if pairs
        else {}
    )
    for e, x in sorted((str(e), str(x)) for e, x in pairs):
        if e in evaluations:
            evaluation_of.setdefault(x, e)
    targets: dict[str, dict[str, str]] = {x: {} for x in exposures}  # exposure -> {edge type: target id}
    # A source exposure names several findings and binaries (req-fedramp-20x-vdr-exposure-7): every one is kept.
    many: dict[str, dict[str, set[str]]] = {x: {EXPOSES_EDGE: set(), AFFECTS_EDGE: set()} for x in exposures}
    for x, target, edge_type in edges.filter(
        edge_type__in=[EXPOSES_EDGE, AFFECTS_EDGE, RUNS_IN_EDGE, OWNED_BY_EDGE, OWNED_BY_HOST_EDGE], from_entity_id__in=sorted(exposures)
    ).values_list("from_entity_id", "to_entity_id", "edge_type"):
        targets[str(x)][edge_type] = str(target)
        if edge_type in (EXPOSES_EDGE, AFFECTS_EDGE):
            many[str(x)][edge_type].add(str(target))
    findings = {
        str(row.entity_id): row
        for row in read_scope.node_relation(scope, ComplianceFinding, db_alias=db_alias).filter(
            entity_id__in=sorted({f for m in many.values() for f in m[EXPOSES_EDGE]})
        )
    }
    names = {
        str(pk): name or ""
        for pk, name in read_scope.node_relation(scope, None, db_alias=db_alias)
        .filter(pk__in=sorted({v for t in targets.values() for v in t.values()} | {c for m in many.values() for c in m[AFFECTS_EDGE]}))
        .values_list("pk", "name")
    }
    out = []
    for exposure_id, exposure in exposures.items():
        evaluation_id = evaluation_of.get(exposure_id)
        linked = targets[exposure_id]
        found = [findings[f] for f in sorted(many[exposure_id][EXPOSES_EDGE]) if f in findings]
        if not found:
            continue  # an exposure with no finding has no detection time and names nothing; it is not listed
        if finding_id is not None and finding_id not in {str(f.entity_id) for f in found}:
            continue
        # The earliest-detected finding stands for the exposure: its detection starts the clock (the worst case).
        finding = min(
            found,
            key=lambda f: (f.first_detected_at is None, f.first_detected_at or datetime.min.replace(tzinfo=UTC), str(f.entity_id)),
        )
        container = linked.get(RUNS_IN_EDGE)
        owner = {
            "program": linked.get(OWNED_BY_EDGE),
            "host": linked.get(OWNED_BY_HOST_EDGE),
            "container": container,
        }.get(exposure.owner_kind)
        out.append(
            {
                "id": evaluation_id,
                "row": evaluations.get(evaluation_id) if evaluation_id else None,
                "exposure_id": exposure_id,
                "exposure": exposure,
                "finding_id": str(finding.entity_id),
                "finding": finding,
                "component": ", ".join(sorted({names.get(c, "") for c in many[exposure_id][AFFECTS_EDGE]} - {""})),
                "owner": names.get(owner, "") if owner else "",
                "container": names.get(container, "") if container else "",
            }
        )
    return sorted(
        out,
        key=lambda e: (
            e["exposure"].finding_source,
            e["exposure"].finding_source_key,
            e["exposure"].component_ref,
            e["exposure"].owner_kind,
            e["exposure"].owner_ref,
            e["exposure"].container_ref,
            e["exposure_id"],
        ),
    )


def _factors_set(row: VdrEvaluation | None) -> list[str]:
    """The factors the scheme's evaluation stores a value for: PAIN only, the one factor a method sets (Q202c)."""
    return ["pain"] if row is not None and row.pain is not None else []


def _base(e: dict[str, Any], p: dict[str, Any]) -> dict[str, Any]:
    detected = e["finding"].first_detected_at
    x = e["exposure"]
    return {
        "evaluation_id": e["id"],
        "exposure_id": e["exposure_id"],
        "exposure": x.get_name(),
        "finding_id": e["finding_id"],
        "finding_source": x.finding_source,
        "finding_source_key": x.finding_source_key,
        "component_ref": x.component_ref,
        "component": e["component"],
        "owner_kind": x.owner_kind,
        "owner_ref": x.owner_ref,
        "owner": e["owner"],
        "container_ref": x.container_ref,
        "container": e["container"],
        "scheme": p["scheme"],
        "fedramp_class": p["fedramp_class"],
        "class_source": "assumed",
        "first_detected_at": detected.isoformat() if detected else None,
    }


def _envelope(everything: list[dict[str, Any]], limit: int) -> dict[str, Any]:
    rows = everything[:limit]
    warnings: dict[str, Any] = {}
    if len(everything) > len(rows):
        warnings["rows_omitted"] = [f"{len(everything) - len(rows)} of {len(everything)} rows were left out; max_results is {limit}"]
    return {
        "nodes": [],
        "edges": [],
        "rows": rows,
        "info": {"row_count": len(rows), "total_rows": len(everything)},
        "warnings": warnings,
    }


def vdr_deadlines(
    search: Search,
    inputs: dict[str, Any],
    *,
    db_alias: str,
    layer: str = "full",
    _evaluations: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """One row per open exposure in the view, each with the v0 bound: `hours`, `due_at`, `remaining_hours`, `overdue`.

    Every row says `bound: true` and `anchor: first_detected_at`. `complete` is true only when the scheme's method backs
    PAIN and a reachability record and an exploitability record cover the exposure (`backed_factors`, Q201e), so a
    timestamp alone never completes an evaluation.

    req-fedramp-20x-vdr-deadlines-1
    """
    p = _inputs(DEADLINES_INPUT_SCHEMA, inputs)
    now = _now(p.get("now"))
    view = p["view"]
    remediation = deadline_hours(p["fedramp_class"], WORST_PAIN, COLUMN_LEV_IRV, db_alias=db_alias)
    evaluation = evaluation_hours(p["fedramp_class"], db_alias=db_alias)
    acceptance = acceptance_hours(db_alias=db_alias)
    hours_for = {
        "evaluation_overdue": evaluation,
        "remediation_due": remediation,
        "remediation_overdue": remediation,
        "acceptance_reached": acceptance,
        "evaluated": remediation,
    }
    evaluations = (
        _evaluations if _evaluations is not None else _open_exposures(p["scheme"], db_alias=db_alias, finding_id=p.get("entity_id"))
    )
    backed = backed_factors([e["exposure_id"] for e in evaluations], scheme=p["scheme"], db_alias=db_alias)
    rows: list[dict[str, Any]] = []
    for e in evaluations:
        row = _base(e, p)
        # Q201e: complete only when the scheme's method backs PAIN and a reachability and an exploitability record
        # cover the exposure (each resolution not None).
        complete = all(v is not None for v in backed[e["exposure_id"]].values())
        detected = e["finding"].first_detected_at
        if view == "detection_unobserved":
            if detected is None:
                rows.append({**row, "hours": None, "due_at": None, "remaining_hours": None, "overdue": None})
            continue
        if detected is None:
            continue  # no deadline is computed or defaulted for it
        factors = _factors_set(e["row"])
        if view == "evaluated" and not factors:
            continue
        hours = hours_for[view]
        due = detected + timedelta(hours=hours)
        remaining = (due - now).total_seconds() / 3600
        overdue = due < now
        if view in ("evaluation_overdue", "remediation_overdue", "acceptance_reached") and not overdue:
            continue
        if view == "evaluation_overdue" and complete:
            continue
        rows.append(
            {
                **row,
                "view": view,
                "anchor": "first_detected_at",
                "bound": True,
                "complete": complete,
                "factors_set": factors,
                "hours": hours,
                "due_at": due.isoformat(),
                "remaining_hours": round(remaining, 2),
                "overdue": overdue,
            }
        )
    rows.sort(key=lambda r: (r["due_at"] is None, r["due_at"] or ""))  # earliest deadline first; a stable sort keeps key order
    return _envelope(rows, p["max_results"])


#: VER-TFR-IRI is a SHOULD for classes C and D, VER-TFR-NRI for class D; a MAY otherwise.
_SHOULD = {"VER-TFR-IRI": {"c", "d"}, "VER-TFR-NRI": {"d"}}


def vdr_incidents(
    search: Search,
    inputs: dict[str, Any],
    *,
    db_alias: str,
    layer: str = "full",
    _evaluations: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """One row per open exposure that is a reportable incident under the rule of the view.

    Row: the evaluation, exposure and finding, `rule`, `modal` (`SHOULD` or `MAY` for the class), the effective
    `likely_exploitable`, `internet_reachable` and `pain` (the backed level, else `N5`, with `pain_source` `backed` or
    `assumed`), and `unsupported`, the factors whose set value nothing backs.

    req-fedramp-20x-vdr-incidents-6
    """
    p = _inputs(INCIDENTS_INPUT_SCHEMA, inputs)
    rule = "VER-TFR-IRI" if p["view"] == "internet_reachable" else "VER-TFR-NRI"
    modal = "SHOULD" if p["fedramp_class"] in _SHOULD[rule] else "MAY"
    evaluations = (
        _evaluations if _evaluations is not None else _open_exposures(p["scheme"], db_alias=db_alias, finding_id=p.get("entity_id"))
    )
    backed = backed_factors([e["exposure_id"] for e in evaluations], scheme=p["scheme"], db_alias=db_alias)
    rows: list[dict[str, Any]] = []
    for e in evaluations:
        got = backed[e["exposure_id"]]
        likely = got["likely_exploitable"] is not False
        reachable = got["internet_reachable"] is not False
        pain = got["pain"] or WORST_PAIN
        if not likely or reachable != (rule == "VER-TFR-IRI"):
            continue
        # VER-TFR-IRI: PAIN above N3. VER-TFR-NRI: PAIN N5 (req-fedramp-20x-vdr-incidents-2, -method-5).
        if (rule == "VER-TFR-IRI" and pain not in ("N4", "N5")) or (rule == "VER-TFR-NRI" and pain != WORST_PAIN):
            continue
        rows.append(
            {
                **_base(e, p),
                "rule": rule,
                "modal": modal,
                "likely_exploitable": likely,
                "internet_reachable": reachable,
                "pain": pain,
                "pain_source": "backed" if got["pain"] is not None else "assumed",
                "unsupported": ["pain"] if _factors_set(e["row"]) and got["pain"] is None else [],
            }
        )
    return _envelope(rows, p["max_results"])


SUMMARY_VIEWS = ("counts", "by_view")
SUMMARY_INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "view": {"type": "string", "enum": list(SUMMARY_VIEWS), "default": "counts"},
        "now": DEADLINES_INPUT_SCHEMA["properties"]["now"],
        "fedramp_class": _COMMON["fedramp_class"],
        "scheme": _COMMON["scheme"],
    },
    "required": ["scheme"],
}
_SUMMARY_LABELS = (
    ("exposures", "Open exposures"),
    ("evaluations", "Open exposures the scheme evaluated"),
    ("evaluation_overdue", "Evaluation overdue"),
    ("remediation_overdue", "Remediation overdue (worst-case bound)"),
    ("acceptance_reached", "Acceptance limit reached"),
    ("evaluated", "Evaluated (PAIN set)"),
    ("detection_unobserved", "Detection time unobserved"),
    ("incidents_internet_reachable", "Reportable incidents, internet-reachable"),
    ("incidents_non_internet_reachable", "Reportable incidents, not internet-reachable"),
)


def vdr_summary(search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """Counts of the `vdr-deadlines` and `vdr-incidents` Searches for one scheme, for cards and charts.

    `counts`: one row with `exposures` (every open exposure), `evaluations` (those the scheme evaluated), `evaluation_overdue`, `remediation_overdue`, `acceptance_reached`, `evaluated`,
    `detection_unobserved`, `incidents_internet_reachable` and `incidents_non_internet_reachable`. `by_view`: the same
    numbers as rows (`view`, `label`, `count`). Each count is the row total of the Search of that name, so the summary can
    never differ from the lists; the open exposures are read once for all of them. ``scheme`` is required (Q198).

    req-fedramp-20x-vdr-summary
    """
    unknown = sorted(set(inputs) - set(SUMMARY_INPUT_SCHEMA["properties"]))
    if unknown:
        raise ValueError(f"unknown input {', '.join(unknown)}")
    view = inputs.get("view", "counts")
    if view not in SUMMARY_VIEWS:
        raise ValueError(f"view must be one of {', '.join(SUMMARY_VIEWS)}")
    shared = {k: v for k, v in inputs.items() if k in ("now", "fedramp_class", "scheme") and v is not None}
    if not isinstance(shared.get("scheme"), str) or not shared["scheme"]:
        raise ValueError("scheme is required: name the evaluation scheme to read (there is no default)")
    shared["max_results"] = 1

    def total(runner: Any, which: str) -> int:
        # `now` belongs to the deadline Searches only; the incident Searches need no clock.
        given = shared if runner is vdr_deadlines else {k: v for k, v in shared.items() if k != "now"}
        return int(runner(search, {**given, "view": which}, db_alias=db_alias, _evaluations=loaded)["info"]["total_rows"])

    loaded = _open_exposures(shared["scheme"], db_alias=db_alias)  # read once and shared by every count below
    counts = {"exposures": len(loaded), "evaluations": sum(1 for e in loaded if e["row"] is not None)}
    for which in ("evaluation_overdue", "remediation_overdue", "acceptance_reached", "evaluated", "detection_unobserved"):
        counts[which] = total(vdr_deadlines, which)
    for which in INCIDENT_VIEWS:
        counts[f"incidents_{which}"] = total(vdr_incidents, which)
    rows = [counts] if view == "counts" else [{"view": k, "label": label, "count": counts[k]} for k, label in _SUMMARY_LABELS]
    return {"nodes": [], "edges": [], "rows": rows, "info": {"row_count": len(rows)}, "warnings": {}}
