"""The backed value of each factor of an exposure under one scheme (`req-fedramp-20x-vdr-pain-9`, `-effective-6`,
`-method-3`).

`backed_factors` returns, for each exposure and under one scheme, `likely_exploitable` and `internet_reachable` as `True`,
`False` or `None`, and `pain` as a level (`N0` to `N5`) or `None`, where `None` means nothing backs a value. The
effective value is that value with `None` read as the worst case (`True` for the two flags, `N5` for `pain`), so the
two never disagree. Each factor has one owner (George, Q199 to Q202):

- **`internet_reachable` and `likely_exploitable`** are the analysis resolutions (`analysis.resolve_reachability`,
  `analysis.resolve_exploitability`): what analyzers (people, tools, the `kev_epss_exploitability` action) concluded.
  They are the same under every scheme. No method computes them, and an evaluation carries neither (Q202c).
- **`pain`** is the scheme's method result, backed only by the registered method: the evaluation's `scheme` is
  registered (`methods.register_method`), its `evaluator` equals the registered evaluator, its `evaluated_at` is set and
  at or after the exposure's `opened_at`, and either a `CITES_INPUT` edge from the evaluation lists `pain` in
  `factors`, or the evaluation's `method_defaults` names, for `pain`, only defaults the method declared (`-method-3`,
  `-method-6`). A judgement made before the exposure was last reopened is about an earlier exposure. The retired
  `CITES_METHOD_INPUT` backs nothing (`-method-9`).

``scheme`` is required and has no default (Q198): every reader names the scheme it reads. If two evaluations of one
scheme ever point at one exposure and disagree, the higher PAIN wins. Reads go through `tap_grid.gryphon.read_scope`
with the caller's `db_alias`.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Any

from tap_grid.gryphon import read_scope

from .methods import METHOD_INPUT_EDGE, declared_defaults_back, method_backs
from .models.vdr_evaluation import VdrEvaluation
from .models.vdr_exposure import VdrExposure

EVALUATES_EDGE = "EVALUATES_EXPOSURE__fedramp_20x_vdr"
EXPOSES_EDGE = "EXPOSES_COMPLIANCE_FINDING__fedramp_20x_vdr"

#: The two factors analysis records answer (`req-fedramp-20x-vdr-reachability`, `-exploitability`).
FLAGS: tuple[str, str] = ("likely_exploitable", "internet_reachable")
#: Every factor `backed_factors` answers.
ALL_FACTORS: tuple[str, str, str] = ("likely_exploitable", "internet_reachable", "pain")
#: PAIN from the lowest to the highest, N0 included (an evaluation may carry it; no timeframe exists for it).
PAIN_ORDER: tuple[str, ...] = ("N0", "N1", "N2", "N3", "N4", "N5")


def _worse_pain(a: str | None, b: str | None) -> str | None:
    if a is None:
        return b
    if b is None:
        return a
    return a if PAIN_ORDER.index(a) >= PAIN_ORDER.index(b) else b


def require_scheme(scheme: object) -> str:
    """``scheme`` when it is a non-empty string; refused, naming the input, otherwise (Q198: no default scheme)."""
    if not isinstance(scheme, str) or not scheme:
        raise ValueError("scheme is required: name the evaluation scheme to read (there is no default)")
    return scheme


def backed_pain(
    exposure_ids: Iterable[str],
    *,
    scheme: str,
    db_alias: str = "default",
    as_of: datetime | None = None,
    opened_at: Mapping[str, datetime | None] | None = None,
) -> dict[str, str | None]:
    """`{exposure_id: level | None}`: the scheme's method-backed PAIN for every requested exposure.

    With ``as_of``, an evaluation or input edge created or written after it backs nothing, so a report built as of an
    instant never takes a PAIN written later (`req-fedramp-20x-vdr-mapping-15`); such an exposure reads as N5.
    ``opened_at`` gives each exposure's ``opened_at`` as the caller read it (the report: from history, as of its
    instant); without it the live value is read.
    """
    require_scheme(scheme)
    wanted = sorted({str(x) for x in exposure_ids})
    out: dict[str, str | None] = dict.fromkeys(wanted)
    if not wanted:
        return out
    scope = read_scope.DEFAULT_SCOPE
    edges = read_scope.edge_relation(scope, db_alias=db_alias)
    evaluated: dict[str, str] = {}  # evaluation id -> exposure id
    links = list(
        edges.filter(edge_type=EVALUATES_EDGE, to_entity_id__in=wanted).values_list(
            "entity_id", "from_entity_id", "to_entity_id"
        )
    )
    if as_of is not None:
        from .analysis import changed_after

        late_links = changed_after([str(e) for e, *_ in links], as_of, db_alias=db_alias)
        links = [link for link in links if str(link[0]) not in late_links]
    for _edge, evaluation, exposure in links:
        evaluated[str(evaluation)] = str(exposure)
    if not evaluated:
        return out
    rows = {
        str(row.entity_id): row
        for row in read_scope.node_relation(scope, VdrEvaluation, db_alias=db_alias).filter(
            entity_id__in=sorted(evaluated), scheme=scheme
        )
    }
    if as_of is not None:
        from .analysis import changed_after

        later = changed_after(rows, as_of, db_alias=db_alias)
        rows = {e: row for e, row in rows.items() if e not in later}
    if not rows:
        return out
    if opened_at is None:
        opened_at = {
            str(entity_id): when
            for entity_id, when in read_scope.node_relation(scope, VdrExposure, db_alias=db_alias)
            .filter(entity_id__in=sorted({evaluated[e] for e in rows}))
            .values_list("entity_id", "opened_at")
        }
    method_input: set[str] = set()  # evaluations with a method-input edge listing pain
    inputs = list(
        edges.filter(edge_type=METHOD_INPUT_EDGE, from_entity_id__in=sorted(rows)).values_list(
            "entity_id", "from_entity_id", "properties"
        )
    )
    if as_of is not None:
        from .analysis import changed_after

        late_edges = changed_after([str(e) for e, _f, _p in inputs], as_of, db_alias=db_alias)
        inputs = [i for i in inputs if str(i[0]) not in late_edges]
    for _edge, evaluation, properties in inputs:
        listed = (properties or {}).get("factors")
        if isinstance(listed, list) and "pain" in listed:
            method_input.add(str(evaluation))
    for evaluation_id in sorted(rows):
        row = rows[evaluation_id]
        exposure = evaluated[evaluation_id]
        if row.evaluated_at is None or row.pain not in PAIN_ORDER or (as_of is not None and row.evaluated_at > as_of):
            continue  # no time, no value, or a stray value the schema refuses: backs nothing
        opened = opened_at.get(exposure)
        if opened is None or row.evaluated_at < opened:
            continue  # made before the exposure was opened or last reopened: backs nothing
        if not method_backs(row.scheme, row.evaluator):
            continue
        defaults = row.method_defaults if isinstance(row.method_defaults, dict) else {}
        if evaluation_id in method_input or declared_defaults_back(row.scheme, defaults.get("pain")):
            # One evaluation per exposure per scheme by its key; if two ever disagree, the worst case wins.
            out[exposure] = _worse_pain(out[exposure], row.pain)
    return out


def backed_factors(exposure_ids: Iterable[str], *, scheme: str, db_alias: str = "default") -> dict[str, dict[str, Any]]:
    """`{exposure_id: {"likely_exploitable": bool | None, "internet_reachable": bool | None, "pain": str | None}}`
    for every requested exposure under ``scheme``. See the module docstring.

    req-fedramp-20x-vdr-exploitability-3
    """
    from .analysis import resolve_exploitability, resolve_reachability

    require_scheme(scheme)
    wanted = sorted({str(x) for x in exposure_ids})
    pain = backed_pain(wanted, scheme=scheme, db_alias=db_alias)
    reach = resolve_reachability(wanted, db_alias=db_alias)
    exploit = resolve_exploitability(wanted, db_alias=db_alias)
    return {
        x: {"likely_exploitable": exploit[x].value, "internet_reachable": reach[x].value, "pain": pain[x]} for x in wanted
    }
