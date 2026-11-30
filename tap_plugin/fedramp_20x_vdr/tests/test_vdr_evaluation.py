"""The VDR evaluation and its edges (`req-fedramp-20x-vdr-evaluation`, `-evidence`, `-method-2`).

Creation through the service layer, required fields, the null convention (null = unobserved), the
values `pain` accepts, the declared natural key proved through `grift_import`, and the edge types:
endpoint rules, required properties, the closed factor and basis lists, and the `factor`
discriminator that lets one evidence node (or one method input) back two factors of one evaluation.

The checks that need the evaluation's edges to read back (a factor with no evidence, a key that
disagrees with its finding) are Searches, shipped with the deadline work; they are not tested here.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
import tap_plugin.compliance_core.models as compliance  # noqa: F401 - trigger model registration
import tap_plugin.fedramp_20x_vdr.models as vdr  # noqa: F401 - trigger model registration
from tap_plugin.fedramp_20x_vdr.tests.conftest import dimension_view

from tap_grid.constraints import InvalidEdgeError
from tap_grid.grift import grift_import
from tap_grid.grift.upgrade import build_header
from tap_grid.models import Edge, Entity
from tap_grid.registry import get_model_class
from tap_grid.services import create_edge, create_node

EVALUATION = "fedramp_20x_vdr__vdr_evaluation"
FINDING = "compliance_core__compliance_finding"
EVIDENCE = "compliance_core__compliance_evidence"
EXPOSURE = "fedramp_20x_vdr__vdr_exposure"
EVALUATES = "EVALUATES_EXPOSURE__fedramp_20x_vdr"
CITES = "CITES_FACTOR_EVIDENCE__fedramp_20x_vdr"
CITES_INPUT = "CITES_INPUT__fedramp_20x_vdr"
RETIRED_INPUT = "CITES_METHOD_INPUT__fedramp_20x_vdr"

FINDING_PAYLOAD = {
    "source": "github_core",
    "source_key": "unified-systems-com/tap#code_scanning#7",
    "name": "CVE-2026-1",
}
EVIDENCE_PAYLOAD = {
    "source": "test",
    "source_key": "evidence-1",
    "name": "WAF rule blocks the payload",
    "kind": "screenshot",
}
EXPOSURE_KEY = {
    "finding_source": FINDING_PAYLOAD["source"],
    "finding_source_key": FINDING_PAYLOAD["source_key"],
    "component_ref": "",
    "owner_kind": "none",
    "owner_ref": "",
    "container_ref": "",
}
EXPOSURE_PAYLOAD = {**EXPOSURE_KEY, "status": "open", "opened_at": "2026-11-29T00:00:00+00:00"}
EVALUATION_PAYLOAD = {**EXPOSURE_KEY, "scheme": "max"}


def _create(type_slug: str, payload: dict[str, Any]) -> Any:
    result = create_node(type_slug, payload)
    assert result.success, f"create_node failed: {result.errors}"
    return get_model_class(type_slug).objects.get(entity=Entity.objects.get(pk=result.entity_id))


def _doc(nodes: list[dict[str, Any]], edges: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    document: dict[str, Any] = {
        "_reserved": {},
        "batches": [
            {
                "batch_entity": {
                    "entity_id": str(uuid.uuid4()),
                    "entity_type": "batch",
                    "name": "vdr evaluation test batch",
                    "dimensions": {},
                },
                "batch_node": {
                    "name": "vdr evaluation test batch",
                    "description": "",
                    "description_json": None,
                    "source": "test",
                    "metadata": {},
                },
                "nodes": nodes,
                "edges": edges or [],
            }
        ],
    }
    document["metadata"] = build_header(document)
    return document


def _ref_node(ref: str, entity_type: str, fields: dict[str, Any], name: str | None = None) -> dict[str, Any]:
    return {
        "entity": {"ref": ref, "entity_type": entity_type, "name": name or fields.get("name", ref), "dimensions": {}},
        "node": dict(fields),
    }


def _ref_edge(ref: str, from_ref: str, to_ref: str, edge_type: str, **props: Any) -> dict[str, Any]:
    return {
        "entity": {"ref": ref, "entity_type": "edge", "dimensions": {}},
        "edge": {"from_ref": from_ref, "to_ref": to_ref, "edge_type": edge_type, "properties": props},
    }


@pytest.mark.django_db
class TestNodes:
    @pytest.mark.spec("req-fedramp-20x-vdr-method-6")
    @pytest.mark.spec("req-fedramp-20x-vdr-method-8")
    def test_the_method_columns_store_defaults_and_the_configuration(self) -> None:
        payload = {
            **EVALUATION_PAYLOAD,
            "method_defaults": {"pain": ["a_default"], "likely_exploitable": ["b_default"]},
            "run_configuration_id": "01a22858-762f-7149-aab4-9e27434921ba",
            "run_configuration_version": 3,
        }
        row = _create(EVALUATION, payload)
        assert row.method_defaults == {"pain": ["a_default"], "likely_exploitable": ["b_default"]}
        assert (str(row.run_configuration_id), row.run_configuration_version) == ("01a22858-762f-7149-aab4-9e27434921ba", 3)

    @pytest.mark.spec("req-fedramp-20x-vdr-method-6")
    @pytest.mark.parametrize(
        "bad",
        [
            {"method_defaults": {"severity": ["x"]}},
            {"method_defaults": {"pain": []}},
            {"method_defaults": {"pain": ["x", "x"]}},
            {"method_defaults": {"pain": "x"}},
            {"method_defaults": ["x"]},
            {"run_configuration_version": 0},
            {"run_configuration_id": "not-a-uuid"},
        ],
    )
    def test_a_malformed_method_column_is_refused(self, bad: dict[str, Any]) -> None:
        result = create_node(EVALUATION, {**EVALUATION_PAYLOAD, **bad})
        assert not result.success

    @pytest.mark.spec("req-fedramp-20x-vdr-method-8")
    @pytest.mark.parametrize(
        "half",
        [{"run_configuration_id": "01a22858-762f-7149-aab4-9e27434921ba"}, {"run_configuration_version": 2}],
    )
    def test_a_half_written_configuration_is_refused(self, half: dict[str, Any]) -> None:
        """Both the id and the version, or neither: the database refuses one without the other."""
        from django.db import IntegrityError, transaction

        try:
            with transaction.atomic():
                result = create_node(EVALUATION, {**EVALUATION_PAYLOAD, **half})
        except IntegrityError:
            return
        assert not result.success, "a configuration id without its version (or the reverse) was stored"

    def test_create_display_and_dimension(self) -> None:
        node = _create(EVALUATION, EVALUATION_PAYLOAD)
        node.entity.refresh_from_db()
        assert node.entity.name == f"VDR {FINDING_PAYLOAD['source_key']}"
        assert dimension_view(node.entity).get("fedramp.rule") == "vdr"

    @pytest.mark.spec("req-fedramp-20x-vdr-evaluation-1")
    @pytest.mark.parametrize(
        "missing",
        ["finding_source", "finding_source_key", "component_ref", "owner_kind", "owner_ref", "container_ref", "scheme"],
    )
    def test_the_exposure_identity_is_required(self, missing: str) -> None:
        payload = {k: v for k, v in EVALUATION_PAYLOAD.items() if k != missing}
        assert not create_node(EVALUATION, payload).success

    @pytest.mark.spec("req-fedramp-20x-vdr-evaluation-2")
    def test_an_unwritten_field_is_unobserved(self) -> None:
        """req-fedramp-20x-vdr-evaluation-2: null is "no one has looked", never false, N5 or ""."""
        node = _create(EVALUATION, EVALUATION_PAYLOAD)
        for field in ("likely_exploitable", "internet_reachable", "pain", "evaluator", "evaluated_at", "rationale"):
            assert getattr(node, field) is None, field

    def test_a_written_value_round_trips(self) -> None:
        node = _create(
            EVALUATION,
            {
                **EVALUATION_PAYLOAD,
                "likely_exploitable": False,
                "internet_reachable": True,
                "evaluator": "a.reviewer",
                "evaluated_at": "2026-10-19T09:00:00+00:00",
                "rationale": "Reached only through the proxy.",
            },
        )
        assert node.likely_exploitable is False and node.internet_reachable is True
        assert node.evaluated_at.isoformat() == "2026-10-19T09:00:00+00:00"

    @pytest.mark.spec("req-fedramp-20x-vdr-evaluation-3")
    @pytest.mark.parametrize(
        "bad",
        [
            {"pain": "N6"},
            {"pain": "n5"},
            {"pain": ""},
            {"pain": 5},
            {"likely_exploitable": "no"},
            {"internet_reachable": 1},
            {"evaluated_at": "yesterday"},
            {"evaluator": 7},
        ],
    )
    def test_values_are_checked(self, bad: dict[str, Any]) -> None:
        """req-fedramp-20x-vdr-evaluation-3: pain outside N0 to N5, a non-boolean factor, a bad date-time is refused."""
        assert not create_node(EVALUATION, {**EVALUATION_PAYLOAD, **bad}).success

    @pytest.mark.spec("req-fedramp-20x-vdr-evaluation-6")
    @pytest.mark.parametrize("pain", [None, "N0", "N1", "N2", "N3", "N4", "N5"])
    def test_pain_is_accepted(self, pain: str | None) -> None:
        made = create_node(EVALUATION, {**EVALUATION_PAYLOAD, "pain": pain})
        assert made.success, made.errors
        assert get_model_class(EVALUATION).objects.get(entity_id=made.entity_id).pain == pain


@pytest.mark.django_db
class TestIdentity:
    @pytest.mark.spec("req-fedramp-20x-vdr-evaluation-1")
    def test_two_writes_for_one_exposure_are_one_node(self) -> None:
        name = f"VDR {FINDING_PAYLOAD['source_key']}"
        ids = []
        for fields in (EVALUATION_PAYLOAD, {**EVALUATION_PAYLOAD, "likely_exploitable": False}):
            result = grift_import(_doc([_ref_node("n", EVALUATION, fields, name=name)]))
            assert result.success, result.errors
            ids.append(result.imported_batches[0].resolved_refs["n"])
        assert ids[0] == ids[1]
        assert get_model_class(EVALUATION).objects.live().count() == 1
        assert get_model_class(EVALUATION).objects.live().get().likely_exploitable is False

    @pytest.mark.spec("req-fedramp-20x-vdr-evaluation-1")
    def test_two_findings_are_two_evaluations(self) -> None:
        for key in ("k1", "k2"):
            fields = {**EVALUATION_PAYLOAD, "finding_source_key": key}
            assert grift_import(_doc([_ref_node("n", EVALUATION, fields, name=f"VDR {key}")])).success
        assert get_model_class(EVALUATION).objects.live().count() == 2

    @pytest.mark.spec("req-fedramp-20x-vdr-evaluation-1")
    def test_one_finding_in_two_containers_is_two_evaluations_per_scheme(self) -> None:
        for container in ("c1", "c2"):
            fields = {**EVALUATION_PAYLOAD, "owner_kind": "container", "owner_ref": container, "container_ref": container}
            for scheme in ("max", "algo"):
                assert grift_import(_doc([_ref_node("n", EVALUATION, {**fields, "scheme": scheme}, name="VDR x")])).success
        assert get_model_class(EVALUATION).objects.live().count() == 4

    def test_an_identity_only_write_on_an_existing_row(self) -> None:
        """What an identity-only GRIFT node does to an evaluation a person already filled in.

        On a core without keep-absent upserts (before unified-systems-com/tap#1128), a GRIFT node under an
        existing key REPLACES the row, so every field it omits goes back to null: that is why the collector
        never sends a node for a key that already has an evaluation, and why its read-then-write window is a
        real hazard. On a core with them, an omitted field is left alone and the same write keeps what the
        person set. The test follows the core it runs against and fails the day the two disagree, so the
        branch can be deleted when ``requires_tap`` moves past the release that carries tap#1128."""
        from tap_grid.service_types import WriteOperation

        keeps_omitted_fields = "absent" in WriteOperation.__dataclass_fields__
        name = f"VDR {FINDING_PAYLOAD['source_key']}"
        populated = {
            **EVALUATION_PAYLOAD,
            "likely_exploitable": False,
            "evaluator": "a.reviewer",
            "rationale": "Only reachable through the proxy.",
        }
        assert grift_import(_doc([_ref_node("n", EVALUATION, populated, name=name)])).success
        assert grift_import(_doc([_ref_node("n", EVALUATION, EVALUATION_PAYLOAD, name=name)])).success
        row = get_model_class(EVALUATION).objects.live().get()
        if keeps_omitted_fields:
            assert row.likely_exploitable is False
            assert row.evaluator == "a.reviewer"
            assert row.rationale == "Only reachable through the proxy."
        else:
            assert row.likely_exploitable is None and row.evaluator is None and row.rationale is None


@pytest.mark.django_db
class TestEdges:
    def _nodes(self) -> dict[str, Any]:
        return {
            "evaluation": _create(EVALUATION, EVALUATION_PAYLOAD),
            "exposure": _create(EXPOSURE, EXPOSURE_PAYLOAD),
            "finding": _create(FINDING, FINDING_PAYLOAD),
            "evidence": _create(EVIDENCE, EVIDENCE_PAYLOAD),
            "other": _create(
                "compliance_core__compliance_boundary", {"name": "boundary", "source": "t", "source_key": "b"}
            ),
        }

    @pytest.mark.spec("req-fedramp-20x-vdr-evaluation-1")
    def test_an_evaluation_evaluates_an_exposure_and_takes_the_dimension(self) -> None:
        n = self._nodes()
        edge = create_edge(n["evaluation"].entity, n["exposure"].entity, EVALUATES)
        assert dimension_view(edge.entity).get("fedramp.rule") == "vdr"

    def test_an_evaluation_no_longer_evaluates_a_finding_directly(self) -> None:
        """EVALUATES_COMPLIANCE_FINDING is removed: the finding is reached through the exposure."""
        import tomllib
        from pathlib import Path

        package = Path(__file__).resolve().parents[1]
        manifest = tomllib.loads((package / "tap-plugin.toml").read_text())
        assert "EVALUATES_COMPLIANCE_FINDING__fedramp_20x_vdr" not in manifest["edges"]
        assert not (package / "edges" / "EVALUATES_COMPLIANCE_FINDING__fedramp_20x_vdr.edge.json").exists()

    @pytest.mark.spec("req-fedramp-20x-vdr-method-2")
    def test_a_method_input_is_cited_for_its_factors_to_any_node(self) -> None:
        n = self._nodes()
        for target in ("evidence", "other", "finding"):
            factors = ["pain", "likely_exploitable"]
            edge = create_edge(n["evaluation"].entity, n[target].entity, CITES_INPUT, properties={"factors": factors})
            assert edge.properties == {"factors": factors}
            assert dimension_view(edge.entity).get("fedramp.rule") == "vdr"

    @pytest.mark.spec("req-fedramp-20x-vdr-method-2")
    @pytest.mark.parametrize(
        "bad",
        [
            {},
            {"factor": "pain"},
            {"factors": []},
            {"factors": "pain"},
            {"factors": ["severity"]},
            {"factors": ["pain", "pain"]},
            {"factors": ["pain"], "basis": "code_not_present"},
        ],
    )
    def test_a_method_input_without_a_valid_factor_is_refused(self, bad: dict[str, Any]) -> None:
        n = self._nodes()
        with pytest.raises(Exception, match=r"(?i)propert|schema|valid|required"):
            create_edge(n["evaluation"].entity, n["evidence"].entity, CITES_INPUT, properties=bad)

    @pytest.mark.spec("req-fedramp-20x-vdr-method-2")
    def test_one_input_cited_for_two_factors_is_one_edge(self) -> None:
        nodes = [
            _ref_node("e", EVALUATION, EVALUATION_PAYLOAD, name=f"VDR {FINDING_PAYLOAD['source_key']}"),
            _ref_node("v", EVIDENCE, EVIDENCE_PAYLOAD),
        ]
        edges = [_ref_edge("c1", "e", "v", CITES_INPUT, factors=["pain", "likely_exploitable"])]
        for _ in range(2):  # re-sent, it is found again by (type, evaluation, input): one edge, not two
            result = grift_import(_doc(nodes, edges))
            assert result.success, result.errors
        (edge,) = Edge.objects.filter(edge_type=CITES_INPUT)
        assert edge.properties == {"factors": ["pain", "likely_exploitable"]}

    @pytest.mark.spec("req-fedramp-20x-vdr-method-9")
    def test_the_retired_type_still_reads_its_old_shape(self) -> None:
        """Rows written before v0.4.0 stay readable and deletable by their discriminator."""
        n = self._nodes()
        edge = create_edge(n["evaluation"].entity, n["evidence"].entity, RETIRED_INPUT, properties={"factor": "pain"})
        assert edge.properties == {"factor": "pain"}

    # The grid permits an edge when EITHER endpoint's declaration or the edge type's sources and
    # targets allow it, and an endpoint that declares nothing (compliance_core's finding, evidence
    # and boundary) allows everything. So what these types can refuse is the edges that point AT an
    # evaluation or a timeframe, which both declare closed.
    @pytest.mark.parametrize(
        ("src", "edge", "props"),
        [
            ("finding", EVALUATES, {}),
            ("evidence", CITES, {"factor": "likely_exploitable", "basis": "code_not_present"}),
            ("other", EVALUATES, {}),
        ],
    )
    def test_nothing_points_at_an_evaluation(self, src: str, edge: str, props: dict[str, Any]) -> None:
        """INBOUND_EDGES = []: an evaluation is judged from outside by nobody."""
        n = self._nodes()
        with pytest.raises(InvalidEdgeError):
            create_edge(n[src].entity, n["evaluation"].entity, edge, properties=props)

    def test_a_timeframe_takes_and_draws_no_edge(self) -> None:
        """A timeframe row is reference data: it is looked up, never wired."""
        n = self._nodes()
        row = _create(
            "fedramp_20x_vdr__vdr_timeframe",
            {
                "rule": "VER-TFR-MAV",
                "fedramp_class": "all",
                "hours": 4608,
                "canon_cell": "192 days",
                "canon_read_at": "2026-10-16",
                "canon_url": "https://www.fedramp.gov/2026/reference/vulnerability-evaluation-and-reporting/",
            },
        )
        with pytest.raises(InvalidEdgeError):
            create_edge(row.entity, n["exposure"].entity, EVALUATES)
        with pytest.raises(InvalidEdgeError):
            create_edge(n["evaluation"].entity, row.entity, EVALUATES)

    def test_evidence_is_cited_with_a_factor_and_a_basis(self) -> None:
        """req-fedramp-20x-vdr-evidence-1."""
        n = self._nodes()
        edge = create_edge(
            n["evaluation"].entity,
            n["evidence"].entity,
            CITES,
            properties={"factor": "internet_reachable", "basis": "protected_at_perimeter", "note": "WAF"},
        )
        assert edge.properties["factor"] == "internet_reachable"
        assert dimension_view(edge.entity).get("fedramp.rule") == "vdr"

    @pytest.mark.parametrize(
        "bad",
        [
            {},
            {"factor": "likely_exploitable"},
            {"basis": "code_not_present"},
            {"factor": "pain", "basis": "code_not_present"},
            {"factor": "severity", "basis": "code_not_present"},
            {"factor": "likely_exploitable", "basis": "we looked"},
            {"factor": "likely_exploitable", "basis": "code_not_present", "extra": "x"},
        ],
    )
    def test_evidence_without_a_valid_factor_and_basis_is_refused(self, bad: dict[str, Any]) -> None:
        """req-fedramp-20x-vdr-evidence-1 and -6: pain is refused until it has a basis list."""
        n = self._nodes()
        with pytest.raises(Exception, match=r"(?i)propert|schema|valid|required"):
            create_edge(n["evaluation"].entity, n["evidence"].entity, CITES, properties=bad)

    def test_one_evidence_node_can_support_both_factors_as_two_edges(self) -> None:
        """req-fedramp-20x-vdr-evidence-2: the factor is the discriminator."""
        nodes = [
            _ref_node("e", EVALUATION, EVALUATION_PAYLOAD, name=f"VDR {FINDING_PAYLOAD['source_key']}"),
            _ref_node("v", EVIDENCE, EVIDENCE_PAYLOAD),
        ]
        both = [
            _ref_edge("c1", "e", "v", CITES, factor="likely_exploitable", basis="code_not_reachable"),
            _ref_edge("c2", "e", "v", CITES, factor="internet_reachable", basis="protected_at_perimeter"),
        ]
        assert grift_import(_doc(nodes, both)).success
        assert Edge.objects.filter(edge_type=CITES).count() == 2

    def test_citing_the_same_evidence_twice_for_one_factor_is_one_edge(self) -> None:
        nodes = [
            _ref_node("e", EVALUATION, EVALUATION_PAYLOAD, name=f"VDR {FINDING_PAYLOAD['source_key']}"),
            _ref_node("v", EVIDENCE, EVIDENCE_PAYLOAD),
        ]
        edges = [_ref_edge("c", "e", "v", CITES, factor="likely_exploitable", basis="code_not_reachable")]
        for _ in range(2):
            result = grift_import(_doc(nodes, edges))
            assert result.success, result.errors
        assert Edge.objects.filter(edge_type=CITES).count() == 1

    def test_a_resent_evaluates_edge_is_the_same_edge(self) -> None:
        nodes = [
            _ref_node("e", EVALUATION, EVALUATION_PAYLOAD, name=f"VDR {FINDING_PAYLOAD['source_key']}"),
            _ref_node("f", EXPOSURE, EXPOSURE_PAYLOAD, name="x"),
        ]
        edges = [_ref_edge("x", "e", "f", EVALUATES)]
        for _ in range(2):
            result = grift_import(_doc(nodes, edges))
            assert result.success, result.errors
        assert Edge.objects.filter(edge_type=EVALUATES).count() == 1
