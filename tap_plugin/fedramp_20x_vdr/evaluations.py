"""The backed value of an evaluation's factors (`req-fedramp-20x-vdr-pain-9`, `-effective-6`, `-method-3`).

A method that lets evidence override its own signals needs to tell "nothing backs a value" from "the value is true", which
the effective value (an unbacked factor reads as the worst case) cannot. `backed_factors` returns, for each exposure and
under one scheme, `likely_exploitable` and `internet_reachable` as `True`, `False` or `None`, and `pain` as a level (`N0`
to `N5`) or `None`, where `None` means nothing backs a value. The effective value is that value with `None` read as the
worst case (`True` for the two flags, `N5` for `pain`), so the two never disagree.

A set factor is backed in one of two ways, and either way only by an evaluation whose `evaluated_at` is at or after the
exposure's `opened_at`: a judgement made before the exposure was last reopened is about an earlier exposure.

- **By a person** (`likely_exploitable` and `internet_reachable` only; never `pain`, which has no basis list yet):
  `evaluator` and `evaluated_at` are set, a `CITES_FACTOR_EVIDENCE` edge for that factor runs from the evaluation, and
  the exposure's finding also cites that evidence through `CITES_COMPLIANCE_EVIDENCE` (`-effective-6`), on a scheme that is
  unregistered or registered with `accepts_evidence=True` (a method's own scheme registered `False` ignores it).
- **By a method** (any of the three): the evaluation's `scheme` is registered (`methods.register_method`), its
  `evaluator` equals the registered evaluator, `evaluated_at` is set, and either a `CITES_INPUT` edge from the
  evaluation lists that factor in `factors`, or the evaluation's `method_defaults` names, for that factor, only defaults
  the method declared (`-method-3`, `-method-6`). The retired `CITES_METHOD_INPUT` backs nothing (`-method-9`).

If two evaluations of one scheme ever point at one exposure and disagree, the worst case wins: `True` over `False`, and
the higher PAIN level. Reads go through `tap_grid.gryphon.read_scope` with the caller's `db_alias`.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from typing import Any

from tap_grid.gryphon import read_scope

from .methods import METHOD_INPUT_EDGE, declared_defaults_back, evidence_accepted, method_backs
from .models.vdr_evaluation import VdrEvaluation
from .models.vdr_exposure import VdrExposure

EVALUATES_EDGE = "EVALUATES_EXPOSURE__fedramp_20x_vdr"
EXPOSES_EDGE = "EXPOSES_COMPLIANCE_FINDING__fedramp_20x_vdr"
FACTOR_EVIDENCE_EDGE = "CITES_FACTOR_EVIDENCE__fedramp_20x_vdr"
FINDING_EVIDENCE_EDGE = "CITES_COMPLIANCE_EVIDENCE__compliance_core"
#: The two factors a person can back with evidence.
FACTORS: tuple[str, str] = ("likely_exploitable", "internet_reachable")
#: Every factor a method can back; `backed_factors` answers all three.
ALL_FACTORS: tuple[str, str, str] = ("likely_exploitable", "internet_reachable", "pain")
#: PAIN from the lowest to the highest, N0 included (an evaluation may carry it; no timeframe exists for it).
PAIN_ORDER: tuple[str, ...] = ("N0", "N1", "N2", "N3", "N4", "N5")
DEFAULT_SCHEME = "max"


def _worse(factor: str, a: Any, b: Any) -> Any:
    if a is None:
        return b
    if b is None:
        return a
    if factor == "pain":
        return a if PAIN_ORDER.index(a) >= PAIN_ORDER.index(b) else b
    return bool(a) or bool(b)


def backed_factors(
    exposure_ids: Iterable[str], *, scheme: str = DEFAULT_SCHEME, db_alias: str = "default"
) -> dict[str, dict[str, Any]]:
    """`{exposure_id: {"likely_exploitable": bool | None, "internet_reachable": bool | None, "pain": str | None}}`
    for every requested exposure, from its evaluations of one scheme. See the module docstring."""
    wanted = sorted({str(x) for x in exposure_ids})
    out: dict[str, dict[str, Any]] = {x: dict.fromkeys(ALL_FACTORS) for x in wanted}
    if not wanted:
        return out
    scope = read_scope.DEFAULT_SCOPE
    edges = read_scope.edge_relation(scope, db_alias=db_alias)

    evaluated: dict[str, str] = {}  # evaluation id -> exposure id
    for evaluation, exposure in edges.filter(edge_type=EVALUATES_EDGE, to_entity_id__in=wanted).values_list(
        "from_entity_id", "to_entity_id"
    ):
        evaluated[str(evaluation)] = str(exposure)
    if not evaluated:
        return out
    rows = {
        str(row.entity_id): row
        for row in read_scope.node_relation(scope, VdrEvaluation, db_alias=db_alias).filter(
            entity_id__in=sorted(evaluated), scheme=scheme
        )
    }
    if not rows:
        return out

    opened_at = {
        str(entity_id): when
        for entity_id, when in read_scope.node_relation(scope, VdrExposure, db_alias=db_alias)
        .filter(entity_id__in=sorted({evaluated[e] for e in rows}))
        .values_list("entity_id", "opened_at")
    }
    finding_of: dict[str, set[str]] = defaultdict(set)  # exposure id -> finding ids
    for exposure, finding in edges.filter(
        edge_type=EXPOSES_EDGE, from_entity_id__in=sorted({evaluated[e] for e in rows})
    ).values_list("from_entity_id", "to_entity_id"):
        finding_of[str(exposure)].add(str(finding))
    factor_evidence: dict[tuple[str, str], set[str]] = defaultdict(set)  # (evaluation, factor) -> evidence ids
    method_input: set[tuple[str, str]] = set()  # (evaluation, factor) with a method-input edge
    for evaluation, target, edge_type, properties in edges.filter(
        edge_type__in=[FACTOR_EVIDENCE_EDGE, METHOD_INPUT_EDGE], from_entity_id__in=sorted(rows)
    ).values_list("from_entity_id", "to_entity_id", "edge_type", "properties"):
        if edge_type == FACTOR_EVIDENCE_EDGE:
            factor = (properties or {}).get("factor")
            if factor in FACTORS:
                factor_evidence[(str(evaluation), factor)].add(str(target))
        else:
            listed = (properties or {}).get("factors")
            for factor in listed if isinstance(listed, list) else ():
                if factor in ALL_FACTORS:
                    method_input.add((str(evaluation), factor))
    cited_by_finding: dict[str, set[str]] = defaultdict(set)
    all_findings = sorted({f for fs in finding_of.values() for f in fs})
    for finding, evidence in edges.filter(edge_type=FINDING_EVIDENCE_EDGE, from_entity_id__in=all_findings).values_list(
        "from_entity_id", "to_entity_id"
    ):
        cited_by_finding[str(finding)].add(str(evidence))

    for evaluation_id in sorted(rows):
        row = rows[evaluation_id]
        exposure = evaluated[evaluation_id]
        if row.evaluated_at is None:
            continue  # neither a person nor a method backs a value with no time
        opened = opened_at.get(exposure)
        if opened is None or row.evaluated_at < opened:
            continue  # made before the exposure was opened or last reopened: backs nothing, for a person or a method
        by_person = bool(row.evaluator) and evidence_accepted(row.scheme)
        by_method = method_backs(row.scheme, row.evaluator)
        defaults = row.method_defaults if isinstance(row.method_defaults, dict) else {}
        cited: set[str] = set()
        for finding in finding_of.get(exposure, ()):
            cited |= cited_by_finding[finding]
        for factor in ALL_FACTORS:
            value = getattr(row, factor)
            if value is None:
                continue
            backed = by_method and (
                (evaluation_id, factor) in method_input
                or declared_defaults_back(row.scheme, defaults.get(factor))
            )
            if not backed and by_person and factor in FACTORS:
                backed = bool(factor_evidence[(evaluation_id, factor)] & cited)
            if not backed:
                continue
            if factor == "pain":
                if value not in PAIN_ORDER:
                    continue  # the schema refuses it; a stray value backs nothing
            else:
                value = bool(value)
            # One evaluation per exposure per scheme by its key; if two ever point at one exposure and disagree, the
            # worst case wins, so a backed worse value is never hidden by a backed better one.
            out[exposure][factor] = _worse(factor, out[exposure][factor], value)
    return out
