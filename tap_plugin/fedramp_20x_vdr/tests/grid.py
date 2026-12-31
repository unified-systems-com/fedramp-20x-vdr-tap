"""Small builders the suite shares: findings, exposures and evaluations written through the service layer.

Every node is written inside the calling test's transaction, where it rolls back and never reaches a real grid.
"""

from __future__ import annotations

from typing import Any

from tap_grid.models import Entity
from tap_grid.services import create_edge, create_node

FINDING = "compliance_core__compliance_finding"
EVIDENCE = "compliance_core__compliance_evidence"
EXPOSURE = "fedramp_20x_vdr__vdr_exposure"
EVALUATION = "fedramp_20x_vdr__vdr_evaluation"
EXPOSES = "EXPOSES_COMPLIANCE_FINDING__fedramp_20x_vdr"
EVALUATES = "EVALUATES_EXPOSURE__fedramp_20x_vdr"
CITES_INPUT = "CITES_INPUT__fedramp_20x_vdr"
RETIRED_INPUT = "CITES_METHOD_INPUT__fedramp_20x_vdr"
REACHABILITY = "fedramp_20x_vdr__network_reachability"
EXPLOITABILITY = "fedramp_20x_vdr__likely_exploitability"
ANALYZES_EXPOSURE = "ANALYZES_EXPOSURE__fedramp_20x_vdr"
KEY_FIELDS = ("finding_source", "finding_source_key", "component_ref", "owner_kind", "owner_ref", "container_ref")


def node(type_slug: str, payload: dict[str, Any], dimensions: dict[str, str] | None = None) -> Entity:
    made = create_node(type_slug, payload, dimensions=dimensions)
    assert made.success, made.errors
    return Entity.objects.get(pk=made.entity_id)


def finding(key: str, *, source: str = "t", **fields: Any) -> Entity:
    return node(FINDING, {"source": source, "source_key": key, "name": key, "status": "open", **fields})


def exposure_fields(found: Entity, **key: str) -> dict[str, str]:
    """An exposure key for a finding: no component, owner `none`, no container, unless given."""
    from tap_plugin.compliance_core.models import ComplianceFinding

    row = ComplianceFinding.objects.get(entity=found)
    fields = {
        "finding_source": row.source,
        "finding_source_key": row.source_key,
        "component_ref": "",
        "owner_kind": "none",
        "owner_ref": "",
        "container_ref": "",
    }
    fields.update(key)
    return fields


OPENED_AT = "2026-10-01T00:00:00+00:00"


def exposure(found: Entity, *, status: str = "open", opened_at: str = OPENED_AT, **key: str) -> Entity:
    """An exposure of the finding, with its EXPOSES_COMPLIANCE_FINDING edge."""
    made = node(EXPOSURE, {**exposure_fields(found, **key), "status": status, "opened_at": opened_at})
    create_edge(made, found, EXPOSES)
    return made


def on_one_host(stable_id: str, *exposures: Entity) -> Entity:
    """A host, and an `OWNED_BY_HOST` edge to it from each exposure, so they share a runner
    (`req-fedramp-20x-vdr-supersession-11`). A hand-made exposure has no owner edge otherwise, so no runner."""
    host = node(
        "computing_core__host",
        {"stable_id": stable_id, "kind": "virtual_machine"},
        dimensions={"tap.computing.host_type": "assert"},
    )
    for made in exposures:
        create_edge(made, host, "OWNED_BY_HOST__fedramp_20x_vdr")
    return host


def evaluation(of: Entity, scheme: str, *, edge: bool = True, **fields: Any) -> Entity:
    """An evaluation of the exposure under the scheme, keyed by the exposure's key, with its EVALUATES_EXPOSURE edge."""
    from tap_plugin.fedramp_20x_vdr.models import VdrExposure

    row = VdrExposure.objects.get(entity=of)
    made = node(EVALUATION, {**{f: getattr(row, f) for f in KEY_FIELDS}, "scheme": scheme, **fields})
    if edge:
        create_edge(made, of, EVALUATES)
    return made


def evidence(key: str) -> Entity:
    return node(EVIDENCE, {"source": "t", "source_key": key, "name": key, "kind": "screenshot"})


ANALYZED_AT = "2026-11-01T00:00:00+00:00"


def analysis_record(kind: str, of: Entity, value: bool, *, analyzer: str = "a.person", analyzed_at: str = ANALYZED_AT) -> Entity:
    """A `network_reachability` or `likely_exploitability` record naming the exposure by `ANALYZES_EXPOSURE`."""
    flag = "reachable" if kind == REACHABILITY else "likely_exploitable"
    made = node(
        kind,
        {"analyzer": analyzer, "analyzer_key": f"{analyzer}-{of.pk}", flag: value, "analysis": {"why": "invented"}, "analyzed_at": analyzed_at},
    )
    create_edge(made, of, ANALYZES_EXPOSURE)
    return made


def reachability(of: Entity, reachable: bool, **kw: Any) -> Entity:
    return analysis_record(REACHABILITY, of, reachable, **kw)


def exploitability(of: Entity, likely: bool, **kw: Any) -> Entity:
    return analysis_record(EXPLOITABILITY, of, likely, **kw)


def back_with_input(evaluated: Entity, factor: str | list[str], target: Entity | None = None) -> Entity:
    """A method's backing: one CITES_INPUT edge listing the factor(s), to the given node or a fresh evidence node."""
    factors = [factor] if isinstance(factor, str) else list(factor)
    target = target or evidence(f"input-{evaluated.pk}-{'-'.join(factors)}")
    create_edge(evaluated, target, CITES_INPUT, {"factors": factors})
    return target
