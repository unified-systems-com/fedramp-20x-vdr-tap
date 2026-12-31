"""Superseded exposures (`req-fedramp-20x-vdr-supersession`; Issue# 128 - fedramp-20x-vdr-tap, FV-1).

An exposure that closes while its finding is still open under another exposure was replaced, not remediated. The collector
marks it with `SUPERSEDED_BY_EXPOSURE`, the report leaves it out, and the exposure that replaced it keeps the clock.
Every value is invented (CVE-2099).
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from tap_plugin.compliance_core.models import ComplianceFinding
from tap_plugin.fedramp_20x_vdr.exposures import is_source_exposure
from tap_plugin.fedramp_20x_vdr.models import VdrExposure
from tap_plugin.fedramp_20x_vdr.report import records as r
from tap_plugin.fedramp_20x_vdr.report.grid import exposure_facts
from tap_plugin.fedramp_20x_vdr.report.schemas import checked
from tap_plugin.fedramp_20x_vdr.supersession import (
    SUPERSEDED_EDGE,
    Supersession,
    judge_from_history,
    read_supersession,
    superseded_exposures,
)
from tap_plugin.fedramp_20x_vdr.tests import grid as g
from tap_plugin.fedramp_20x_vdr.tests._report import summary_of
from tap_plugin.fedramp_20x_vdr.tests.test_source_exposure import C, Estate, _node, _open
from tap_plugin.fedramp_20x_vdr.tests.test_vdr_exposures import World, _collector, _edge, _run

from tap.pytest_harness import isolated_registry
from tap_cares.registry import collector_registry

from tap_grid.models import Edge, Entity
from tap_grid.services import create_edge, delete_edge_by_entity, patch_node

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])

DETECTED = "2026-12-01T00:00:00+00:00"
T0 = datetime(2026, 12, 3, tzinfo=UTC)


def _tf() -> r.Timeframes:
    return r.Timeframes(
        fedramp_class="b", evaluation_hours=7 * 24, acceptance_hours=192 * 24, deadline_hours=lambda p, c: 720
    )


def _docs(facts: list[r.ExposureFacts], start: datetime, end: datetime) -> r.Documents:
    docs = r.build_documents(
        facts, uri="https://example.com/cpo", periods={"vdt": (start, end), "avi": (start, end)}, generated_at=end,
        tf=_tf(), scheme="algo",
    )  # fmt: skip
    checked(docs.by_kind())  # every document still validates against FedRAMP's schemas
    return docs


def _report(start: datetime) -> tuple[list[r.ExposureFacts], r.Documents]:
    end = datetime.now(UTC)
    facts = exposure_facts("algo", end, db_alias="default")
    return facts, _docs(facts, start, end)


def _tid(x: VdrExposure) -> str:
    return r.tracking_id({f: getattr(x, f) for f in r.EXPOSURE_KEY_FIELDS})


def _remediated(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [row for row in rows if row.get("finalDisposition") == "Remediated"]


def _marks() -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for old, new in Edge.objects.filter(edge_type=SUPERSEDED_EDGE).values_list("from_entity_id", "to_entity_id"):
        out.setdefault(str(old), set()).add(str(new))
    return out


def _counts(job: Any) -> dict[str, int]:
    return dict(job.report["counts"]["component"])


def _host_without_os(stable_id: str) -> Entity:
    return _node(C + "host", {"stable_id": stable_id, "kind": "virtual_machine"}, {"tap.computing.host_type": "assert"})


def _give_os(host: Entity) -> None:
    os_node = _node(C + "operating_system", {"os_id": "amzn", "version_id": "2023", "build_id": "b-late"})
    create_edge(host, os_node, "RUNS_OPERATING_SYSTEM__computing_core")


def _two_binaries_of_one_source(e: Estate, stable_id: str = "web-a") -> tuple[Entity, Entity, Entity]:
    """A host with no operating system node, and two binaries of source `widget`, each with an open finding."""
    host = _host_without_os(stable_id)
    devel = e.package("widget-devel", host, sources=("widget",))
    tools = e.package("widget-tools", host, sources=("widget",))
    return (
        host,
        e.finding(devel, host, f"{stable_id}-devel", detected=DETECTED),
        e.finding(tools, host, f"{stable_id}-tools", detected=DETECTED),
    )


def _resolve(finding: Entity) -> None:
    assert patch_node(ComplianceFinding.objects.get(entity=finding).entity_id, {"status": "resolved"}).success


@pytest.fixture
def isolate_collector_registry() -> Iterator[None]:
    with isolated_registry(collector_registry):
        yield


@pytest.fixture
def algo(method_registry: Any) -> Any:
    method_registry.register_method(
        scheme="algo", evaluator="algo", collector=("tests", "algo"), documented_defaults=()
    )
    return method_registry


def _evaluate(x: VdrExposure, pain: str, at: datetime) -> Entity:
    """A complete evaluation of the exposure at `at`: the method backs PAIN, and a record covers each flag."""
    of = Entity.objects.get(pk=x.entity_id)
    evaluated = g.evaluation(of, "algo", pain=pain, evaluator="algo", evaluated_at=at.isoformat())
    g.back_with_input(evaluated, "pain")
    g.reachability(of, False, analyzed_at=at.isoformat())
    g.exploitability(of, True, analyzed_at=at.isoformat())
    return evaluated


class TestEachKeyPart:
    """Q263c: any close while a finding is still open under another open exposure, whichever part of the key changed."""

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-1")
    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-5")
    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-18")
    def test_the_component_changes_when_the_hosts_operating_system_arrives(
        self, isolate_collector_registry: Any
    ) -> None:
        """The field case: two per-binary exposures become one source exposure, and nothing is patched."""
        start = datetime.now(UTC) - timedelta(seconds=1)
        e = Estate()
        host, f_devel, f_tools = _two_binaries_of_one_source(e)
        collector = _collector()
        _run(collector)
        old = _open()
        assert len(old) == 2 and not any(is_source_exposure(x.component_ref) for x in old)

        _give_os(host)
        job = _run(collector)
        (new,) = _open()
        assert is_source_exposure(new.component_ref)
        assert {VdrExposure.objects.get(entity_id=x.entity_id).status for x in old} == {"closed"}
        for finding in (f_devel, f_tools):
            assert ComplianceFinding.objects.get(entity_id=finding.pk).status == "open"
        # The collector marked each close, in the run that closed it.
        assert _marks() == {str(x.entity_id): {str(new.entity_id)} for x in old}
        assert {k: _counts(job)[k] for k in ("new", "closed", "superseded")} == {"new": 1, "closed": 2, "superseded": 2}
        assert "Superseded, not remediated: 2 of the closed" in summary_of(job)
        assert superseded_exposures(db_alias="default") == {
            str(x.entity_id): frozenset({str(new.entity_id)}) for x in old
        }

        # The report: one open record, nothing remediated, the two old ones in no document.
        facts, docs = _report(start)
        old_ids = {_tid(x) for x in old}
        assert [row["providerTrackingId"] for row in docs.vdt["vulnerabilities"]] == [_tid(new)]
        assert [row["providerTrackingId"] for row in docs.mrh["activeVulnerabilities"]] == [_tid(new)]
        assert _remediated(docs.vdt["vulnerabilities"]) == [] and _remediated(docs.mrh["activeVulnerabilities"]) == []
        assert docs.superseded == {tid: (_tid(new),) for tid in sorted(old_ids)}
        # Q264a: the tracking id changes, and the successor names the ids it replaces. The screen cuts none of them.
        (row,) = docs.vdt["vulnerabilities"]
        assert _tid(new) not in old_ids
        for tid in old_ids:
            assert tid in row["supplementaryRiskInformation"]
        assert "Replaces vdr-exposure:" in row["supplementaryRiskInformation"] and docs.removals == []
        assert row["detection"]["detectedAt"] == "2026-12-01T00:00:00Z", "detection is the findings', so it carries"

        # A second run changes nothing, and writes nothing.
        again = _run(collector)
        assert "No changes" in summary_of(again)

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-1")
    def test_the_component_changes_when_a_vendor_statement_arrives(self, isolate_collector_registry: Any) -> None:
        start = datetime.now(UTC) - timedelta(seconds=1)
        e = Estate()
        e.scenario("web-b")
        collector = _collector()
        _run(collector)
        old = _open()
        assert len(old) == 2
        e.fixed_widget()
        _run(collector)
        (new,) = _open()
        assert is_source_exposure(new.component_ref)
        assert _marks() == {str(x.entity_id): {str(new.entity_id)} for x in old}
        _facts, docs = _report(start)
        assert len(docs.vdt["vulnerabilities"]) == 1 and _remediated(docs.mrh["activeVulnerabilities"]) == []

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-1")
    def test_the_owner_changes_when_a_program_is_found_to_run_the_package(
        self, isolate_collector_registry: Any
    ) -> None:
        from tap_plugin.fedramp_20x_vdr.tests.test_vdr_exposures import host_ref

        start = datetime.now(UTC) - timedelta(seconds=1)
        w = World()
        root = w.package("tap")
        container = w.container("web", w.image_with(root))
        w.finding(root, "f1")
        collector = _collector()
        _run(collector)
        (old,) = _open()
        assert old.owner_kind == "container"

        program = w.program("tap-web", runs_on=host_ref("container-web"))
        _edge(program, "RUNS_PACKAGE", root)
        _edge(container, "RUNS_PROGRAM", program)
        _run(collector)
        (new,) = _open()
        assert new.owner_kind == "program" and (new.component_ref, new.container_ref) == (
            old.component_ref,
            old.container_ref,
        )
        assert _marks() == {str(old.entity_id): {str(new.entity_id)}}
        _facts, docs = _report(start)
        assert [row["providerTrackingId"] for row in docs.vdt["vulnerabilities"]] == [_tid(new)]
        assert docs.superseded == {_tid(old): (_tid(new),)}

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-1")
    def test_a_container_stops_while_another_still_runs_the_image(self, isolate_collector_registry: Any) -> None:
        """Q263c: nothing was fixed, so the stopped container's exposure is superseded by the running one's."""
        start = datetime.now(UTC) - timedelta(seconds=1)
        w = World()
        package = w.package("openssl")
        image = w.image_with(package)
        w.container("a", image)
        b = w.container("b", image)
        w.finding(package, "f1")
        collector = _collector()
        _run(collector)
        assert len(_open()) == 2
        assert delete_edge_by_entity(
            Edge.objects.get(edge_type="RUNS_IMAGE__computing_core", from_entity_id=b.pk).entity_id
        ).success
        _run(collector)
        (kept,) = _open()
        (stopped,) = VdrExposure.objects.filter(status="closed")
        assert _marks() == {str(stopped.entity_id): {str(kept.entity_id)}}
        _facts, docs = _report(start)
        assert [row["providerTrackingId"] for row in docs.vdt["vulnerabilities"]] == [_tid(kept)]
        assert _remediated(docs.mrh["activeVulnerabilities"]) == []


class TestRemediationIsStillRemediation:
    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-2")
    def test_a_resolved_finding_closes_its_exposure_unmarked_and_reports_remediated(
        self, isolate_collector_registry: Any
    ) -> None:
        start = datetime.now(UTC) - timedelta(seconds=1)
        w = World()
        package = w.package("openssl")
        image = w.image_with(package)
        w.container("a", image)
        w.container("b", image)
        finding = w.finding(package, "f1")
        collector = _collector()
        _run(collector)
        _resolve(finding)
        job = _run(collector)
        assert _marks() == {} and _counts(job)["superseded"] == 0
        _facts, docs = _report(start)
        assert len(_remediated(docs.vdt["vulnerabilities"])) == 2 and docs.superseded == {}
        # Two closed exposures share the finding, so history is asked; the finding was not open, so neither is superseded.
        assert superseded_exposures(db_alias="default") == {}
        assert "No changes" in summary_of(_run(collector)) and _marks() == {}

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-2")
    def test_the_fix_after_a_re_key_is_reported_once_under_the_successor(self, isolate_collector_registry: Any) -> None:
        start = datetime.now(UTC) - timedelta(seconds=1)
        e = Estate()
        host, f_devel, f_tools = _two_binaries_of_one_source(e)
        collector = _collector()
        _run(collector)
        old = _open()
        _give_os(host)
        _run(collector)
        (new,) = _open()
        _resolve(f_devel)
        _resolve(f_tools)
        _run(collector)
        assert _open() == []
        _facts, docs = _report(start)
        assert [row["providerTrackingId"] for row in _remediated(docs.vdt["vulnerabilities"])] == [_tid(new)]
        assert [row["providerTrackingId"] for row in docs.mrh["activeVulnerabilities"]] == [_tid(new)]
        assert set(docs.superseded) == {_tid(x) for x in old}, "superseded stays superseded after the fix"


class TestReopening:
    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-4")
    def test_an_exposure_that_reopens_loses_its_mark_and_its_next_close_is_judged_afresh(
        self, isolate_collector_registry: Any
    ) -> None:
        start = datetime.now(UTC) - timedelta(seconds=1)
        e = Estate()
        _host, _widget, _tools, f_widget, f_tools = e.scenario("web-c")
        collector = _collector()
        _run(collector)
        binaries = _open()
        statement = e.fixed_widget()
        _run(collector)
        (source,) = _open()
        assert set(_marks()) == {str(x.entity_id) for x in binaries}

        # The statement is withdrawn: the source exposure closes, replaced by the two binaries' own, which reopen.
        assert patch_node(statement.pk, {"state": "withdrawn"}).success
        job = _run(collector)
        assert {str(x.entity_id) for x in _open()} == {str(x.entity_id) for x in binaries}
        assert _marks() == {str(source.entity_id): {str(x.entity_id) for x in binaries}}
        assert _counts(job)["superseded_marks_removed"] == 2 and _counts(job)["superseded"] == 1

        # The findings are then fixed: the binaries' exposures are remediated, each once; the source's stays out.
        _resolve(f_widget)
        _resolve(f_tools)
        _run(collector)
        _facts, docs = _report(start)
        assert {row["providerTrackingId"] for row in _remediated(docs.vdt["vulnerabilities"])} == {
            _tid(x) for x in binaries
        }
        assert set(docs.superseded) == {_tid(source)}

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-4")
    def test_a_mark_left_on_an_open_exposure_never_hides_its_fix(self, isolate_collector_registry: Any) -> None:
        """A run that reopened an exposure and failed before removing its mark leaves the mark on an open exposure. If the
        finding is fixed before the next run, that run must remove the mark and the fix must read as remediated."""
        start = datetime.now(UTC) - timedelta(seconds=1)
        w = World()
        package = w.package("openssl")
        image = w.image_with(package)
        w.container("a", image)
        w.container("b", image)
        finding = w.finding(package, "f1")
        collector = _collector()
        _run(collector)
        one, other = _open()
        create_edge(Entity.objects.get(pk=one.entity_id), Entity.objects.get(pk=other.entity_id), SUPERSEDED_EDGE)
        _resolve(finding)
        # The mark is removed before any close is sent: a run that fails at the closes leaves no closed exposure marked.
        from tap_plugin.fedramp_20x_vdr.collectors.vdr_exposures.collector import VdrExposuresCollector

        sent: list[str] = []
        real = VdrExposuresCollector._batch

        def refuse_closes(nodes: Any, *args: Any) -> Any:
            if any(n["node"]["status"] == "closed" for n in nodes):
                sent.append("close")
                batch = real(nodes, *args)
                batch["nodes"][0]["node"]["status"] = "not-a-status"  # refused by the importer
                return batch
            return real(nodes, *args)

        with pytest.MonkeyPatch.context() as patched:
            patched.setattr(VdrExposuresCollector, "_batch", staticmethod(refuse_closes))
            _run(collector, ok=False)
        assert sent == ["close"] and _marks() == {} and len(_open()) == 2
        job = _run(collector)
        assert _marks() == {} and _counts(job)["superseded_marks_removed"] == 0 and _counts(job)["superseded"] == 0
        _facts, docs = _report(start)
        assert len(_remediated(docs.vdt["vulnerabilities"])) == 2 and docs.superseded == {}

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-4")
    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-15")
    def test_an_edge_made_after_the_report_instant_does_not_change_that_instant(self) -> None:
        """Remediated at the instant; reopened and closed superseded afterwards. The earlier instant still says remediated."""
        found = g.finding("late-1", first_detected_at=DETECTED)
        old = g.exposure(found, opened_at=DETECTED, component_ref="one")
        new = g.exposure(found, opened_at=DETECTED, component_ref="two")
        assert patch_node(ComplianceFinding.objects.get(entity=found).entity_id, {"status": "resolved"}).success
        assert patch_node(old.pk, {"status": "closed"}).success
        instant = datetime.now(UTC)
        create_edge(old, new, SUPERSEDED_EDGE)

        def at(when: datetime) -> r.ExposureFacts:
            (facts,) = [f for f in exposure_facts("algo", when, db_alias="default") if f.key["component_ref"] == "one"]
            return facts

        assert at(instant).superseded_at is None
        assert r.disposition(at(instant), instant, _tf()).value == r.REMEDIATED
        assert at(datetime.now(UTC)).superseded_at is not None


class TestClosedBeforeTheEdgeExisted:
    """Q263b: an exposure the released code closed has no edge. The collector may not read history, so the reader judges
    it from history, the same way, every time; the kept reports correct themselves on the next run."""

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-3")
    def test_history_says_what_was_replaced_and_the_report_corrects_itself(
        self, isolate_collector_registry: Any
    ) -> None:
        start = datetime.now(UTC) - timedelta(seconds=1)
        collector = _collector()
        e = Estate()
        host, _f1, _f2 = _two_binaries_of_one_source(e)
        _run(collector)
        old = _open()
        _give_os(host)
        _run(collector)
        (new,) = _open()
        # As v0.6.2 left it: closed, with no mark.
        for edge in Edge.objects.filter(edge_type=SUPERSEDED_EDGE):
            assert delete_edge_by_entity(edge.entity_id).success
        assert _marks() == {}

        expected = {str(x.entity_id): {str(new.entity_id)} for x in old}
        assert judge_from_history([str(x.entity_id) for x in old], db_alias="default") == expected
        assert superseded_exposures(db_alias="default") == {k: frozenset(v) for k, v in expected.items()}
        _facts, docs = _report(start)
        assert _remediated(docs.mrh["activeVulnerabilities"]) == []
        assert [row["providerTrackingId"] for row in docs.mrh["activeVulnerabilities"]] == [_tid(new)]
        assert set(docs.superseded) == {_tid(x) for x in old}
        (row,) = docs.vdt["vulnerabilities"]
        assert all(_tid(x) in row["supplementaryRiskInformation"] for x in old)
        # The collector writes nothing for them: it stays idempotent.
        assert "No changes" in summary_of(_run(collector)) and _marks() == {}


class TestAStoppedContainerGivesNothingToAnother:
    """George, Q469: the anchor, the reductions and the citation stay on the runner. The mark does not change."""

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-11")
    def test_the_running_container_keeps_its_own_clock_and_cites_nothing(
        self, isolate_collector_registry: Any, algo: Any
    ) -> None:
        start = datetime.now(UTC) - timedelta(seconds=1)
        w = World()
        package = w.package("openssl")
        image = w.image_with(package)
        w.container("a", image)
        b = w.container("b", image)
        w.finding(package, "f1")
        collector = _collector()
        _run(collector)
        (stopping,) = [x for x in _open() if "container-b" in x.container_ref]
        first = datetime.now(UTC)
        evaluated = _evaluate(stopping, "N4", first)
        assert patch_node(evaluated.pk, {"pain": "N3"}).success  # a reduction on the exposure that will stop

        assert delete_edge_by_entity(
            Edge.objects.get(edge_type="RUNS_IMAGE__computing_core", from_entity_id=b.pk).entity_id
        ).success
        _run(collector)
        (kept,) = _open()
        later = datetime.now(UTC)
        _evaluate(kept, "N2", later)

        facts, docs = _report(start)
        # The stopped container's exposure is still superseded: marked, left out, never remediated.
        assert _marks() == {str(stopping.entity_id): {str(kept.entity_id)}}
        assert list(docs.superseded) == [_tid(stopping)]
        assert _remediated(docs.mrh["activeVulnerabilities"]) == []
        # The running container's exposure takes nothing from it.
        (found,) = [f for f in facts if f.open]
        assert found.replaces == () and found.predecessor_evaluated_at is None
        assert found.held_before_evaluated_at is None and found.predecessor_pain_versions == ()
        assert r.evaluation_completed_at(found) == later
        (row,) = docs.vdt["vulnerabilities"]
        assert row["providerTrackingId"] == _tid(kept) and row["evaluationCompletedAt"] == r.instant(later)
        assert row.get("painReductionEvents", []) == []
        assert _tid(stopping) not in row.get("supplementaryRiskInformation", "")


class TestTheClockCarries:
    """Q264b to d: the earliest completed evaluation in the chain anchors the clocks; no rating carries; reductions do."""

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-6")
    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-7")
    def test_the_successor_keeps_the_predecessors_evaluation_date_once_it_is_evaluated(
        self,
        isolate_collector_registry: Any,
        algo: Any,
    ) -> None:
        start = datetime.now(UTC) - timedelta(seconds=1)
        e = Estate()
        host, _f1, _f2 = _two_binaries_of_one_source(e)
        collector = _collector()
        _run(collector)
        old = _open()
        first = datetime.now(UTC)
        evaluated = _evaluate(old[0], "N4", first)
        # A reduction on the old exposure, before the re-key.
        assert patch_node(evaluated.pk, {"pain": "N3"}).success

        _give_os(host)
        _run(collector)
        (new,) = _open()

        # Before a method evaluates the successor: unevaluated, with no rating, LEV or IRV taken from what it replaced.
        facts, docs = _report(start)
        (found,) = [f for f in facts if f.open]
        assert (found.evaluated_at, found.pain, found.likely_exploitable, found.internet_reachable) == (
            None,
            None,
            None,
            None,
        )
        assert found.predecessor_evaluated_at == first and r.evaluation_completed_at(found) is None
        (row,) = docs.vdt["vulnerabilities"]
        assert "evaluationCompletedAt" not in row and "currentRating" not in row
        assert "Not evaluated under scheme algo" in row["supplementaryRiskInformation"]
        # Its reductions are facts that happened, so they are already cited.
        assert [event["rating"] for event in row["painReductionEvents"]] == [3]

        # The method evaluates the successor, later: the clock still runs from the first evaluation.
        later = datetime.now(UTC)
        assert later > first
        _evaluate(new, "N2", later)
        facts, docs = _report(start)
        (found,) = [f for f in facts if f.open]
        assert found.evaluated_at == later and r.evaluation_completed_at(found) == first
        (row,) = docs.vdt["vulnerabilities"]
        assert row["evaluationCompletedAt"] == r.instant(first) and row["currentRating"] == 2
        # N3 to N2 across the change of identity is not a reduction event: no rating carried over.
        assert [event["rating"] for event in row["painReductionEvents"]] == [3]

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-6")
    def test_a_predecessor_whose_analysis_record_was_withdrawn_still_gives_its_evaluation_time(
        self,
        isolate_collector_registry: Any,
        algo: Any,
    ) -> None:
        """The KEV and EPSS action withdraws its record when an exposure closes, so the completion cannot be read again."""
        from tap_grid.services import delete_node

        e = Estate()
        host, _f1, _f2 = _two_binaries_of_one_source(e)
        collector = _collector()
        _run(collector)
        old = _open()
        first = datetime.now(UTC)
        _evaluate(old[0], "N4", first)
        _give_os(host)
        _run(collector)
        for record in Entity.objects.filter(entity_type=g.EXPLOITABILITY):
            assert delete_node(record.pk).success
        facts = exposure_facts("algo", datetime.now(UTC), db_alias="default")
        (found,) = [f for f in facts if f.open]
        assert found.predecessor_evaluated_at == first


class TestTheRecords:
    """The pure mapping (`report.records`), as a table."""

    KEY = {
        "finding_source": "t",
        "finding_source_key": "k",
        "component_ref": "",
        "owner_kind": "none",
        "owner_ref": "",
        "container_ref": "",
    }

    def _facts(self, **over: Any) -> r.ExposureFacts:
        base: dict[str, Any] = {
            "key": self.KEY, "open": True, "detected_at": datetime(2026, 12, 1, tzinfo=UTC),
            "created_at": datetime(2026, 12, 1, tzinfo=UTC), "detection_source": "scanner", "finding_name": "n",
        }  # fmt: skip
        return r.ExposureFacts(**{**base, **over})

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-18")
    def test_superseded_is_the_first_row_whatever_else_is_true(self) -> None:
        at = datetime(2026, 12, 10, tzinfo=UTC)
        false_positive = r.ExceptionFacts(kind="false-positive", justification=None, description="x", in_force_since=T0)
        facts = self._facts(open=False, closed_at=T0, superseded_at=T0, superseded_by=("vdr-exposure:" + "a" * 64,),
                            exceptions=(false_positive,), withdrawn_at=T0)  # fmt: skip
        assert r.disposition(facts, at, _tf()) == r.Disposition(r.SUPERSEDED, since=T0)
        docs = _docs([facts], T0 - timedelta(days=1), at)
        assert docs.superseded == {r.tracking_id(self.KEY): ("vdr-exposure:" + "a" * 64,)} and docs.withdrawn == {}
        assert docs.vdt["vulnerabilities"] == [] and docs.mrh["activeVulnerabilities"] == []

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-6")
    @pytest.mark.parametrize(
        ("own", "before", "expected"),
        [
            (None, T0, None),  # not itself evaluated: unevaluated, whatever it replaced
            (T0 + timedelta(days=5), None, T0 + timedelta(days=5)),
            (T0 + timedelta(days=5), T0, T0),  # the earliest in the chain
            (T0, T0 + timedelta(days=5), T0),  # a successor that was already evaluated earlier keeps its own
        ],
    )
    def test_evaluation_completed_at_is_the_earliest_in_the_chain_once_evaluated(
        self, own: datetime | None, before: datetime | None, expected: datetime | None
    ) -> None:
        facts = self._facts(evaluated_at=own, predecessor_evaluated_at=before)
        assert r.evaluation_completed_at(facts) == expected

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-6")
    def test_the_deadline_and_the_acceptance_clock_run_from_the_earliest_evaluation(self) -> None:
        own = T0 + timedelta(days=40)
        facts = self._facts(evaluated=True, evaluated_at=own, predecessor_evaluated_at=T0, pain="N3",
                            likely_exploitable=True, internet_reachable=False)  # fmt: skip
        # 720 hours (30 days) from the first evaluation is past at day 45; from the successor's own it would not be.
        at = T0 + timedelta(days=45)
        assert r.overdue(facts, at, _tf())["isOverdue"] is True
        assert r.overdue(self._facts(evaluated=True, evaluated_at=own, pain="N3", likely_exploitable=True,
                                     internet_reachable=False), at, _tf())["isOverdue"] is False  # fmt: skip
        # 192 days from the first evaluation makes it accepted by rule.
        late = T0 + timedelta(days=193)
        assert r.disposition(facts, late, _tf()) == r.Disposition(r.ACCEPTED, by_rule=True)

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-7")
    def test_reductions_are_merged_in_time_order_each_sequence_by_itself(self) -> None:
        day = lambda n: T0 + timedelta(days=n)  # noqa: E731
        first = ((day(0), "N5"), (day(2), "N3"))  # one reduction, day 2
        second = ((day(1), "N4"), (day(4), "N2"))  # one reduction, day 4
        own = ((day(5), "N4"), (day(6), "N3"))  # N2 to N4 across the change is no event; one reduction, day 6
        facts = self._facts(pain="N3", pain_versions=own, predecessor_pain_versions=(second, first))
        record = r.detail(facts, r.Disposition(r.ACTIVE), day(7), _tf(), "algo")
        assert record["painReductionEvents"] == [
            {"reducedAt": r.instant(day(2)), "rating": 3},
            {"reducedAt": r.instant(day(4)), "rating": 2},
            {"reducedAt": r.instant(day(6)), "rating": 3},
        ]
        # Never rated itself, nothing lowered before: no field. Never rated itself, something lowered before: those events.
        assert "painReductionEvents" not in r.detail(
            self._facts(predecessor_pain_versions=(((day(0), "N5"),),)), r.Disposition(r.ACTIVE), day(7), _tf(), "algo"
        )
        only = r.detail(self._facts(predecessor_pain_versions=(first,)), r.Disposition(r.ACTIVE), day(7), _tf(), "algo")
        assert only["painReductionEvents"] == [{"reducedAt": r.instant(day(2)), "rating": 3}]


class TestTheChain:
    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-5")
    def test_predecessors_follow_a_chain_of_any_length_and_stop_on_a_loop(self) -> None:
        chain = Supersession(
            {"a": frozenset({"b"}), "b": frozenset({"c"}), "x": frozenset({"c"}), "c": frozenset({"a"})}
        )
        assert chain.of("a") == frozenset({"b"}) and chain.of("zz") == frozenset()
        assert chain.predecessors("c") == frozenset({"a", "b", "x"})
        assert chain.predecessors("b") == frozenset({"a", "c", "x"})
        assert Supersession({}).predecessors("a") == frozenset()

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-5")
    def test_a_twice_replaced_exposure_is_cited_by_the_last_successor(self, isolate_collector_registry: Any) -> None:
        """Per-binary, then per-source when the statement arrives, then per-binary again when it is withdrawn is a reopen;
        a true chain is made here by hand: a to b to c."""
        start = datetime.now(UTC) - timedelta(seconds=1)
        found = g.finding("chain-1", first_detected_at=DETECTED)
        a = g.exposure(found, status="closed", opened_at=DETECTED, component_ref="one")
        b = g.exposure(found, status="closed", opened_at=DETECTED, component_ref="two")
        c = g.exposure(found, opened_at=DETECTED, component_ref="three")
        create_edge(a, b, SUPERSEDED_EDGE)
        create_edge(b, c, SUPERSEDED_EDGE)
        g.on_one_host("vm-chain-1", a, b, c)
        assert read_supersession(db_alias="default").predecessors(str(c.pk)) == frozenset({str(a.pk), str(b.pk)})
        facts, docs = _report(start)
        (last,) = [f for f in facts if f.open]
        ids = {
            name: r.tracking_id(f.key)
            for f in facts
            for name in ("one", "two", "three")
            if f.key["component_ref"] == name
        }
        assert last.replaces == tuple(sorted((ids["one"], ids["two"])))
        assert docs.superseded == dict(sorted({ids["one"]: (ids["two"],), ids["two"]: (ids["three"],)}.items()))
        assert [row["providerTrackingId"] for row in docs.mrh["activeVulnerabilities"]] == [ids["three"]]
