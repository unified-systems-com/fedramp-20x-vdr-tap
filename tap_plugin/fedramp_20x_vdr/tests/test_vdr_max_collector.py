"""The VDR-max collector (`req-fedramp-20x-vdr-collector`), end to end through `run_collection`.

Findings and exposures are seeded through the service layer inside each test, where they roll back and can never
reach a real grid. The collector reads them through Gryphon and writes through GRIFT, so these tests exercise both
paths. They cover the definition of done (every open exposure gets an all-null `max` evaluation), idempotence, that an
evaluation a person has written is never overwritten, and that closed exposures are left alone.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from tap_cares.run_context import CollectionContext
import tap_plugin.compliance_core.models as compliance  # noqa: F401 - trigger model registration
import tap_plugin.fedramp_20x_vdr.models as vdr  # noqa: F401 - trigger model registration
from tap_plugin.fedramp_20x_vdr.collectors.vdr_max.collector import VdrMaxCollector
from tap_plugin.fedramp_20x_vdr.tests.grid import KEY_FIELDS, evaluation, exposure, finding

from tap.pytest_harness import isolated_registry
from tap_cares.models import Collector
from tap_plugin.fedramp_20x_vdr.tests._report import entries, summary_of
from tap_cares.runs import RunStatus
from tap_cares.registry import collector_registry, reconcile_collector_nodes, register_collector
from tap_cares.services import run_collection
from tap_cares.tests.fakes import seed_test_configurations
from tap_grid.grift.upgrade import build_header
from tap_grid.models import Edge, Entity
from tap_grid.registry import get_model_class

EVALUATION = "fedramp_20x_vdr__vdr_evaluation"
EVALUATES = "EVALUATES_EXPOSURE__fedramp_20x_vdr"
FACTORS = ("likely_exploitable", "internet_reachable", "pain", "evaluator", "evaluated_at", "rationale")

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


@pytest.fixture
def isolate_collector_registry() -> Iterator[None]:
    """Snapshot and empty the collector registry for the test, restore on exit."""
    with isolated_registry(collector_registry):
        yield


def _entity(node_id: Any) -> Entity:
    return Entity.objects.get(pk=node_id)


def _register(key: str = "vdr-max") -> Collector:
    register_collector(
        key=key,
        cls=VdrMaxCollector,
        scope="tap_plugin.fedramp_20x_vdr.tests",
        name="VDR max fixture",
        description="fixture",
    )
    reconcile_collector_nodes()
    seed_test_configurations()  # its one not-configurable run configuration, as the plugin seed ships it
    collector = Collector.objects.get(collector_registry=f"tap_plugin.fedramp_20x_vdr.tests:{key}")
    assert isinstance(collector, Collector)
    return collector


def _run(collector: Collector) -> Any:
    job = run_collection(collector)
    job.refresh_from_db()
    assert (job.status, job.conclusion) == ("complete", "complete"), job.report
    return job


def _evaluations() -> dict[tuple[str, str], Any]:
    """Every live evaluation by (finding_source_key, container_ref)."""
    return {(e.finding_source_key, e.container_ref): e for e in get_model_class(EVALUATION).objects.live()}


def _in(container: str) -> dict[str, str]:
    return {"owner_kind": "container", "owner_ref": container, "container_ref": container}


class TestDefinitionOfDone:
    @pytest.mark.spec("req-fedramp-20x-vdr-collector-1")
    @pytest.mark.spec("req-fedramp-20x-vdr-method-1")
    def test_every_open_exposure_gets_one_all_null_max_evaluation(self, isolate_collector_registry: Any) -> None:
        a = finding("a")
        exposure(a, **_in("c1"))
        exposure(a, **_in("c2"))
        exposure(finding("b"))
        job = _run(_register())
        evaluations = _evaluations()
        assert sorted(evaluations) == [("a", "c1"), ("a", "c2"), ("b", "")]
        for e in evaluations.values():
            assert all(getattr(e, f) is None for f in FACTORS), "every factor is unobserved"
            assert e.scheme == "max"
        assert "3 new evaluation" in summary_of(job)

    @pytest.mark.spec("req-fedramp-20x-vdr-collector-10")
    def test_the_run_reports_no_scopes_and_its_counts(self, isolate_collector_registry: Any) -> None:
        exposure(finding("a"))
        job = _run(_register())
        assert job.report["scopes_declared"] == "none" and job.report["scopes"] == []
        assert job.report["counts"]["component"] == {"new_evaluations": 1, "reconnected": 0}
        assert job.report["counts"]["diagnostics"]["info"]["by_code"]["BATCH_SUBMITTED"] == 1

    @pytest.mark.spec("req-fedramp-20x-vdr-collector-1")
    def test_each_evaluation_is_tied_to_its_own_exposure_and_copies_its_key(self, isolate_collector_registry: Any) -> None:
        a = finding("a")
        x1, x2 = exposure(a, **_in("c1")), exposure(a, **_in("c2"))
        _run(_register())
        by_exposure = {str(e.to_entity_id): str(e.from_entity_id) for e in Edge.objects.filter(edge_type=EVALUATES)}
        assert by_exposure == {
            str(x1.pk): str(_evaluations()[("a", "c1")].entity_id),
            str(x2.pk): str(_evaluations()[("a", "c2")].entity_id),
        }
        row = vdr.VdrExposure.objects.get(entity=x1)
        assert all(getattr(_evaluations()[("a", "c1")], f) == getattr(row, f) for f in KEY_FIELDS)

    @pytest.mark.spec("req-fedramp-20x-vdr-collector-1")
    def test_a_closed_exposure_gets_none(self, isolate_collector_registry: Any) -> None:
        exposure(finding("open"))
        exposure(finding("closed"), status="closed")
        _run(_register())
        assert sorted(_evaluations()) == [("open", "")]


class TestWhatItLeavesAlone:
    @pytest.mark.spec("req-fedramp-20x-vdr-collector-3")
    def test_an_evaluation_a_person_wrote_is_never_overwritten(self, isolate_collector_registry: Any) -> None:
        """The node is not re-emitted, so its fields survive; it only gets its missing edge."""
        mine = exposure(finding("mine"))
        exposure(finding("new"))
        written = evaluation(
            mine,
            edge=False,
            likely_exploitable=False,
            evaluator="a.reviewer",
            evaluated_at="2026-10-19T09:00:00+00:00",
            rationale="Only reachable through the proxy.",
        )
        version_before = written.version
        _run(_register())
        got = _evaluations()[("mine", "")]
        assert got.likely_exploitable is False and got.evaluator == "a.reviewer"
        assert got.rationale == "Only reachable through the proxy."
        assert _entity(written.pk).version == version_before, "the entity was not even rewritten"
        assert sorted(_evaluations()) == [("mine", ""), ("new", "")]
        edge = Edge.objects.get(edge_type=EVALUATES, from_entity_id=written.pk)
        assert str(edge.to_entity_id) == str(mine.pk)

    @pytest.mark.spec("req-fedramp-20x-vdr-collector-6")
    def test_an_evaluation_with_no_edge_is_reconnected_and_only_with_the_edge(self, isolate_collector_registry: Any) -> None:
        x = exposure(finding("orphan"))
        evaluation(x, edge=False, rationale="typed by hand")
        assert not Edge.objects.filter(edge_type=EVALUATES).exists()
        collector = _register()
        job = _run(collector)
        assert "reconnected 1" in summary_of(job) and "0 new evaluation" in summary_of(job)
        assert [str(e.to_entity_id) for e in Edge.objects.filter(edge_type=EVALUATES)] == [str(x.pk)]
        assert _evaluations()[("orphan", "")].rationale == "typed by hand"
        assert len(_evaluations()) == 1, "no second evaluation was made"
        assert "No new evaluations" in summary_of(_run(collector)), "and the next run has nothing left to do"

    def test_a_closed_exposure_keeps_its_evaluation(self, isolate_collector_registry: Any) -> None:
        x = exposure(finding("will-close"))
        collector = _register()
        _run(collector)
        from tap_grid.services import patch_node

        assert patch_node(x.pk, {"status": "closed"}).success
        _run(collector)
        assert sorted(_evaluations()) == [("will-close", "")], "never deleted, closed or not"


class TestIdempotence:
    @pytest.mark.spec("req-fedramp-20x-vdr-collector-2")
    def test_a_second_run_emits_nothing_and_changes_nothing(self, isolate_collector_registry: Any) -> None:
        exposure(finding("a"))
        exposure(finding("b"))
        collector = _register()
        _run(collector)
        before = {k: (e.entity_id, _entity(e.entity_id).version) for k, e in _evaluations().items()}
        edges_before = Edge.objects.filter(edge_type=EVALUATES).count()
        second = _run(collector)
        after = {k: (e.entity_id, _entity(e.entity_id).version) for k, e in _evaluations().items()}
        assert before == after
        assert Edge.objects.filter(edge_type=EVALUATES).count() == edges_before == 2
        assert "No new evaluations" in summary_of(second)

    def test_a_new_exposure_is_picked_up_on_the_next_run(self, isolate_collector_registry: Any) -> None:
        exposure(finding("old"))
        collector = _register()
        _run(collector)
        exposure(finding("later"))
        _run(collector)
        assert sorted(_evaluations()) == [("later", ""), ("old", "")]


class TestReadsThatDisagree:
    """The overwrite guard is only as good as the read behind it, so a read that looks wrong stops the run."""

    def _failing_run(self, collector: Collector) -> Any:
        job = run_collection(collector)
        job.refresh_from_db()
        assert job.status == RunStatus.FAILED.value, (job.status, job.report)
        return job

    @pytest.mark.spec("req-fedramp-20x-vdr-collector-7")
    def test_an_existing_set_that_reads_empty_while_evaluations_are_connected_submits_nothing(
        self, isolate_collector_registry: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from tap_plugin.fedramp_20x_vdr.collectors.vdr_max import collector as module

        exposure(finding("a"))
        collector = _register()
        _run(collector)
        before = {k: _entity(e.entity_id).version for k, e in _evaluations().items()}
        exposure(finding("b"))

        real = module.execute_gryphon_raw

        def _flaky(query: str, inputs: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
            if query == module.EXISTING_EVALUATIONS:
                return {"nodes": [], "edges": []}  # the bare empty envelope: looks like "none exist"
            return real(query, inputs, **kwargs)

        monkeypatch.setattr(module, "execute_gryphon_raw", _flaky)
        job = self._failing_run(collector)
        assert (job.conclusion, job.conclusion_reason) == ("failed", "error")  # req-fedramp-20x-vdr-collector-10
        assert any(e.get("message_code") == "INCONSISTENT_READ" for e in entries(job, "error"))
        monkeypatch.undo()
        assert sorted(_evaluations()) == [("a", "")], "nothing was submitted, not even the legitimate new one"
        assert {k: _entity(e.entity_id).version for k, e in _evaluations().items()} == before

    @pytest.mark.spec("req-fedramp-20x-vdr-collector-7")
    def test_a_read_that_raises_fails_the_run_and_submits_nothing(
        self, isolate_collector_registry: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from tap_plugin.fedramp_20x_vdr.collectors.vdr_max import collector as module

        exposure(finding("a"))

        def _boom(*args: Any, **kwargs: Any) -> dict[str, Any]:
            raise RuntimeError("the read failed")

        monkeypatch.setattr(module, "execute_gryphon_raw", _boom)
        self._failing_run(_register())
        monkeypatch.undo()
        assert _evaluations() == {}


class TestWriteSurface:
    @pytest.mark.spec("req-fedramp-20x-vdr-collector-5")
    def test_it_submits_one_batch_and_does_not_override_the_abort_default(
        self, isolate_collector_registry: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """One GRIFT batch through submit_grift, abort-on-rejection kept, under core's format "1" header."""
        exposure(finding("a"))
        calls: list[dict[str, Any]] = []
        original = CollectionContext.submit_grift

        def _spy(self: Any, document: Any, **kwargs: Any) -> Any:
            calls.append(
                {
                    "batches": len(document["batches"]),
                    "header": document["metadata"]["grift_version"],
                    "header_from_core": document["metadata"] == build_header(document),
                    "kwargs": kwargs,
                }
            )
            return original(self, document, **kwargs)

        monkeypatch.setattr(CollectionContext, "submit_grift", _spy)
        _run(_register())
        assert calls == [{"batches": 1, "header": "1", "header_from_core": True, "kwargs": {}}]
