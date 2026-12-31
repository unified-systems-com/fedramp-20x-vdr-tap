"""The clock follows the finding (`req-fedramp-20x-vdr-supersession-10`; Issue# 131 - fedramp-20x-vdr-tap).

A finding can move from one open exposure to another with neither closing, so nothing is superseded. The receiving
exposure still takes the earliest completed evaluation among the exposures that held the finding before it: the time
only, never a rating, LEV or IRV (George, Q457, "carry the clock"). It can therefore be overdue at the moment it is
evaluated. Every value is invented (CVE-2099).
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from tap_plugin.fedramp_20x_vdr.exposures import is_source_exposure
from tap_plugin.fedramp_20x_vdr.models import VdrExposure
from tap_plugin.fedramp_20x_vdr.report import records as r
from tap_plugin.fedramp_20x_vdr.report.grid import exposure_facts
from tap_plugin.fedramp_20x_vdr.supersession import (
    SUPERSEDED_EDGE,
    Supersession,
    held_before,
    holder_carries_clock,
    runner_of,
    same_runner,
    scoped_to_runner,
)
from tap_plugin.fedramp_20x_vdr.tests import grid as g
from tap_plugin.fedramp_20x_vdr.tests.test_source_exposure import CVE, Estate, _open, stream_ref
from tap_plugin.fedramp_20x_vdr.tests.test_supersession import DETECTED, T0, _docs, _evaluate, _report, _tf, _tid
from tap_plugin.fedramp_20x_vdr.tests.test_vdr_exposures import World, _collector, _run

from tap.pytest_harness import batch_ctx, isolated_registry
from tap_cares.registry import collector_registry

from tap_grid.models import Edge, Entity
from tap_grid.services import create_edge, delete_edge_by_entity, patch_node

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])

VULN = "compliance_core__compliance_vulnerability"
CONCERNS = "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core"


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


def day(n: int) -> datetime:
    return T0 + timedelta(days=n)


def _row(x: Entity) -> VdrExposure:
    return VdrExposure.objects.get(entity=x)


def _fact(facts: list[r.ExposureFacts], x: VdrExposure) -> r.ExposureFacts:
    (found,) = [f for f in facts if r.tracking_id(f.key) == _tid(x)]
    return found


def _record(docs: r.Documents, x: VdrExposure) -> dict[str, Any]:
    (row,) = [row for row in docs.vdt["vulnerabilities"] if row["providerTrackingId"] == _tid(x)]
    return row


def _moved_binary(e: Estate, collector: Any) -> tuple[VdrExposure, Any]:
    """The source exposure of `widget` and `widget-tools`, and the statement that keeps both in it. Narrowing the
    statement to `widget` moves the `widget-tools` finding to an exposure of its own, and the source stays open."""
    e.scenario()
    statement = e.fixed_widget()
    _run(collector)
    (source,) = _open()
    assert is_source_exposure(source.component_ref)
    return source, statement


def _move(statement: Any, source: VdrExposure, collector: Any) -> VdrExposure:
    assert patch_node(statement.pk, {"binary_packages": ["widget"]}).success
    job = _run(collector)
    assert job.report["counts"]["component"]["edges_moved"] > 0
    assert VdrExposure.objects.get(entity_id=source.entity_id).status == "open"
    (binary,) = [x for x in _open() if x.entity_id != source.entity_id]
    assert binary.finding_source_key == "vm-a-tools"
    return binary


def _always_open(_exposure: str, _at: datetime) -> bool:
    return True


def _one_runner(_one: str, _other: str) -> bool:
    return True


class TestTheRunner:
    """`supersession.runner_of` and `same_runner` (George, Q467 and Q469): the container, otherwise the one host."""

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-11")
    def test_the_runner_is_the_container_when_there_is_one_otherwise_the_one_host(self) -> None:
        assert runner_of({"container": {"c1"}, "host": set(), "program": {"p"}}) == ("container", "c1")
        assert runner_of({"container": {"c1"}, "host": {"h1"}}) == ("container", "c1")
        # A host owner and a program owner on one host are one runner.
        host_owner, program_owner = runner_of({"host": {"h1"}}), runner_of({"host": {"h1"}, "program": {"p"}})
        assert host_owner == program_owner == ("host", "h1") and same_runner(host_owner, program_owner)

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-11")
    def test_an_exposure_with_no_one_runner_has_none_and_shares_it_with_nothing(self) -> None:
        for levels in ({}, {"host": set()}, {"host": {"h1", "h2"}}, {"container": {"c1", "c2"}, "host": {"h1"}}):
            assert runner_of(levels) is None
        assert not same_runner(None, None) and not same_runner(None, ("host", "h1"))
        assert not same_runner(("host", "h1"), ("host", "h2")) and not same_runner(("host", "x"), ("container", "x"))

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-11")
    def test_a_holder_on_another_runner_never_counts(self) -> None:
        current = [("a", "f", day(0)), ("b", "f", day(2)), ("c", "f", day(5))]
        together = {"a", "c"}
        found = held_before(
            current, was_open=_always_open, on_one_runner=lambda one, other: {one, other} <= together
        )
        assert found == {"c": frozenset({"a"})}

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-11")
    def test_the_chain_is_followed_only_through_exposures_on_one_runner(self) -> None:
        marks = Supersession({"a": frozenset({"b"}), "b": frozenset({"c"}), "x": frozenset({"c"})})
        together = {"b", "c", "a"}
        chain = scoped_to_runner(marks, lambda one, other: {one, other} <= together)
        assert chain.predecessors("c") == frozenset({"a", "b"})
        assert marks.predecessors("c") == frozenset({"a", "b", "x"}) and marks.of("x") == frozenset({"c"})


class TestHeldBefore:
    """`supersession.held_before`, as a table of edges `(exposure, finding, when the edge was made)`."""

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-10")
    def test_an_earlier_edge_to_the_same_finding_held_it_before(self) -> None:
        current = [("a", "f", day(0)), ("b", "f", day(2)), ("c", "g", day(1))]
        assert held_before(current, was_open=_always_open, on_one_runner=_one_runner) == {"b": frozenset({"a"})}

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-10")
    def test_an_edge_since_removed_still_counts_and_a_chain_names_every_holder(self) -> None:
        current = [("c", "f", day(5))]
        former = [("a", "f", day(0)), ("b", "f", day(2))]
        assert held_before(current, former, was_open=_always_open, on_one_runner=_one_runner) == {"c": frozenset({"a", "b"})}

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-10")
    def test_edges_made_together_and_other_findings_give_nothing(self) -> None:
        assert held_before([("a", "f", day(0)), ("b", "f", day(0))], was_open=_always_open, on_one_runner=_one_runner) == {}
        former = [("b", "g", day(-3)), ("a", "f", day(0))]
        assert held_before([("a", "f", day(0))], former, was_open=_always_open, on_one_runner=_one_runner) == {}
        assert held_before([], was_open=_always_open, on_one_runner=_one_runner) == {}

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-10")
    def test_only_a_holder_open_when_the_receiving_edge_was_made_carries(self) -> None:
        """`a` closed on day 1, `b` is open throughout; `c` receives the finding on day 5."""
        asked: list[tuple[str, datetime]] = []

        def was_open(exposure: str, at: datetime) -> bool:
            asked.append((exposure, at))
            return exposure == "b" or at < day(1)

        current = [("a", "f", day(0)), ("b", "f", day(2)), ("c", "f", day(5))]
        # `b` received it on day 2, after `a` had closed: nothing. `c` takes from `b` alone.
        assert held_before(current, was_open=was_open, on_one_runner=_one_runner) == {"c": frozenset({"b"})}
        # Each earlier holder is asked about at the time the receiving edge was made.
        assert sorted(asked) == sorted([("a", day(2)), ("a", day(5)), ("b", day(5))])

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-10")
    def test_the_one_place_that_decides_says_open_holders_only(self) -> None:
        """George confirmed open holders only (Q467)."""
        assert holder_carries_clock(True) is True and holder_carries_clock(False) is False


class TestTheRecords:
    """The pure mapping (`report.records`): the carried time counts once the exposure's own evaluation is complete."""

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
            "key": self.KEY,
            "open": True,
            "detected_at": datetime(2026, 12, 1, tzinfo=UTC),
            "created_at": datetime(2026, 12, 1, tzinfo=UTC),
            "detection_source": "scanner",
            "finding_name": "n",
        }
        return r.ExposureFacts(**{**base, **over})

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-10")
    @pytest.mark.parametrize(
        ("own", "replaced", "held", "expected"),
        [
            (None, None, T0, None),  # not itself evaluated: unevaluated, whoever held the finding before
            (T0 + timedelta(days=5), None, None, T0 + timedelta(days=5)),  # no such history: its own
            (T0 + timedelta(days=5), None, T0, T0),
            (T0, None, T0 + timedelta(days=5), T0),  # its own is earlier: kept
            (T0 + timedelta(days=5), T0 + timedelta(days=2), T0, T0),  # the earliest of all three
            (T0 + timedelta(days=5), T0, T0 + timedelta(days=2), T0),
        ],
    )
    def test_evaluation_completed_at_is_the_earliest_once_evaluated(
        self, own: datetime | None, replaced: datetime | None, held: datetime | None, expected: datetime | None
    ) -> None:
        facts = self._facts(evaluated_at=own, predecessor_evaluated_at=replaced, held_before_evaluated_at=held)
        assert r.evaluation_completed_at(facts) == expected

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-10")
    def test_it_can_be_overdue_at_the_moment_it_is_evaluated(self) -> None:
        own = T0 + timedelta(days=40)
        rated = {"evaluated": True, "evaluated_at": own, "pain": "N3", "likely_exploitable": True,
                 "internet_reachable": False}  # fmt: skip
        # 720 hours (30 days) from the earlier exposure's evaluation is already past when this one is evaluated.
        assert r.overdue(self._facts(**rated, held_before_evaluated_at=T0), own, _tf())["isOverdue"] is True
        assert r.overdue(self._facts(**rated), own, _tf())["isOverdue"] is False
        late = self._facts(**rated, held_before_evaluated_at=T0)
        record = r.detail(late, r.Disposition(r.ACTIVE), own, _tf(), "algo")
        assert record["evaluationCompletedAt"] == r.instant(T0) and record["currentRating"] == 3


class TestAFindingMovesWithNoClose:
    """End to end, with the exposure collector making the move (`edges_moved`)."""

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-10")
    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-15")
    def test_the_receiving_exposure_keeps_the_earlier_evaluation_time_and_nothing_else(
        self, isolate_collector_registry: Any, algo: Any
    ) -> None:
        start = datetime.now(UTC) - timedelta(seconds=1)
        e = Estate()
        collector = _collector()
        source, statement = _moved_binary(e, collector)
        first = datetime.now(UTC)
        evaluated = _evaluate(source, "N4", first)
        assert patch_node(evaluated.pk, {"pain": "N3"}).success  # a reduction on the source exposure
        before_the_move = datetime.now(UTC)

        binary = _move(statement, source, collector)

        # Before a method evaluates the receiving exposure: unevaluated, with nothing taken from the source.
        facts, docs = _report(start)
        found = _fact(facts, binary)
        assert (found.evaluated_at, found.pain, found.likely_exploitable, found.internet_reachable) == (
            None,
            None,
            None,
            None,
        )
        assert found.held_before_evaluated_at == first and r.evaluation_completed_at(found) is None
        row = _record(docs, binary)
        assert "evaluationCompletedAt" not in row and "currentRating" not in row

        # The method evaluates it, later: its clock runs from the source's evaluation, and its results are its own.
        later = datetime.now(UTC)
        assert later > first
        _evaluate(binary, "N2", later)
        facts, docs = _report(start)
        found = _fact(facts, binary)
        assert (found.evaluated_at, found.pain) == (later, "N2")
        assert (found.likely_exploitable, found.internet_reachable) == (True, False)
        assert r.evaluation_completed_at(found) == first
        row = _record(docs, binary)
        assert row["evaluationCompletedAt"] == r.instant(first) and row["currentRating"] == 2
        # Nothing was replaced: no id is named, no reduction of the source's is cited, nothing is superseded.
        assert found.replaces == () and found.predecessor_evaluated_at is None
        assert row.get("painReductionEvents", []) == []
        assert _tid(source) not in row.get("supplementaryRiskInformation", "")
        assert docs.superseded == {}

        # The source exposure has no such history: it keeps its own time and its own rating.
        kept = _fact(facts, source)
        assert kept.held_before_evaluated_at is None and r.evaluation_completed_at(kept) == first
        assert kept.pain == "N3" and _record(docs, source)["currentRating"] == 3

        # As of an instant before the move: the source holds the finding with its own time, and the receiving
        # exposure is not there at all.
        then = exposure_facts("algo", before_the_move, db_alias="default")
        assert [r.tracking_id(f.key) for f in then] == [_tid(source)]
        (was,) = then
        assert was.held_before_evaluated_at is None and r.evaluation_completed_at(was) == first
        _docs(then, start, before_the_move)

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-10")
    def test_an_exposure_whose_finding_nobody_else_held_is_unchanged(
        self, isolate_collector_registry: Any, algo: Any
    ) -> None:
        start = datetime.now(UTC) - timedelta(seconds=1)
        e = Estate()
        host = e.host("vm-a")
        e.finding(e.package("widget", host), host, "vm-a-widget", detected=DETECTED)
        _run(_collector())
        (x,) = _open()
        at = datetime.now(UTC)
        _evaluate(x, "N3", at)
        facts, docs = _report(start)
        (found,) = facts
        assert found.held_before_evaluated_at is None and found.predecessor_evaluated_at is None
        assert r.evaluation_completed_at(found) == at
        assert _record(docs, x)["evaluationCompletedAt"] == r.instant(at)

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-10")
    def test_two_exposures_one_run_opened_for_one_finding_keep_their_own_times(
        self, isolate_collector_registry: Any, algo: Any
    ) -> None:
        """Two containers run one image: neither exposure held the finding before the other."""
        w = World()
        package = w.package("openssl")
        image = w.image_with(package)
        w.container("a", image)
        w.container("b", image)
        w.finding(package, "f1")
        _run(_collector())
        one, two = _open()
        first = datetime.now(UTC)
        _evaluate(one, "N4", first)
        later = datetime.now(UTC)
        _evaluate(two, "N2", later)
        facts = exposure_facts("algo", datetime.now(UTC), db_alias="default")
        for x, at in ((one, first), (two, later)):
            found = _fact(facts, x)
            assert found.held_before_evaluated_at is None and r.evaluation_completed_at(found) == at

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-10")
    def test_a_same_run_pair_stays_simultaneous_in_a_past_report_after_one_edge_is_removed(
        self, isolate_collector_registry: Any, algo: Any
    ) -> None:
        """The batch that made an edge is read from its history, so removing the edge later changes nothing."""
        w = World()
        package = w.package("openssl")
        image = w.image_with(package)
        w.container("a", image)
        w.container("b", image)
        w.finding(package, "f1")
        _run(_collector())
        made = {str(x.entity_id): x for x in _open()}
        edges = sorted(
            Edge.objects.filter(edge_type=g.EXPOSES, from_entity_id__in=list(made)),
            key=lambda e: Entity.objects.get(pk=e.entity_id).created_at,
        )
        assert len(edges) == 2
        one, two = (made[str(e.from_entity_id)] for e in edges)
        first = datetime.now(UTC)
        _evaluate(one, "N4", first)
        later = datetime.now(UTC)
        _evaluate(two, "N2", later)
        before = datetime.now(UTC)

        assert delete_edge_by_entity(edges[0].entity_id).success

        facts = exposure_facts("algo", before, db_alias="default")
        for x, at in ((one, first), (two, later)):
            found = _fact(facts, x)
            assert found.held_before_evaluated_at is None and r.evaluation_completed_at(found) == at


class TestTheClockStaysWhereTheFindingWasFound:
    """A clock belongs to where the finding was found (George, Q467): an open exposure elsewhere on the grid, for
    the same image finding, is not an earlier holder."""

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-11")
    def test_a_second_container_started_later_does_not_take_the_first_containers_clock(
        self, isolate_collector_registry: Any, algo: Any
    ) -> None:
        w = World()
        package = w.package("openssl")
        image = w.image_with(package)
        w.container("a", image)
        w.finding(package, "f1")
        collector = _collector()
        _run(collector)
        (one,) = _open()
        first = datetime.now(UTC)
        _evaluate(one, "N4", first)

        w.container("b", image)  # another runner starts the same image, in a later run
        _run(collector)
        (two,) = [x for x in _open() if x.entity_id != one.entity_id]
        assert two.container_ref != one.container_ref and two.finding_source_key == one.finding_source_key
        later = datetime.now(UTC)
        _evaluate(two, "N2", later)

        facts = exposure_facts("algo", datetime.now(UTC), db_alias="default")
        for x, at in ((one, first), (two, later)):
            found = _fact(facts, x)
            assert found.held_before_evaluated_at is None and r.evaluation_completed_at(found) == at


class TestAHolderClosedLongAgo:
    """A finding that reappears under a new exposure after the old one was fixed does not inherit the old anchor."""

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-10")
    def test_an_exposure_closed_before_the_receiving_edge_gives_nothing_and_an_open_one_gives_its_time(
        self, algo: Any
    ) -> None:
        start = datetime.now(UTC) - timedelta(seconds=1)
        vuln = g.node(VULN, {"vuln_id": CVE, "title": "widget flaw"})
        found = g.finding("back-again", first_detected_at=DETECTED)
        create_edge(found, vuln, CONCERNS)
        # Closed with a completed evaluation, and no other exposure of the finding beside it: it reads remediated.
        fixed = g.exposure(found, opened_at=DETECTED, component_ref="one")
        first = datetime.now(UTC)
        _evaluate(_row(fixed), "N4", first)
        assert patch_node(fixed.pk, {"status": "closed"}).success
        # The finding is seen again, under another exposure, which stays open and is evaluated. Each exposure is made
        # in a batch of its own, as a later collector run would make it: edges one batch made were made together.
        with batch_ctx():
            again = g.exposure(found, opened_at=DETECTED, component_ref="two")
        second = datetime.now(UTC)
        _evaluate(_row(again), "N3", second)
        # A third exposure receives the same finding while that one is open.
        with batch_ctx():
            third_x = g.exposure(found, opened_at=DETECTED, component_ref="three")
        third = datetime.now(UTC)
        assert first < second < third
        _evaluate(_row(third_x), "N2", third)
        g.on_one_host("vm-back-again", fixed, again, third_x)

        facts, docs = _report(start)
        # The exposure closed before `again` received the finding gives it nothing.
        back = _fact(facts, _row(again))
        assert back.held_before_evaluated_at is None and r.evaluation_completed_at(back) == second
        assert _record(docs, _row(again))["evaluationCompletedAt"] == r.instant(second)
        # The open one gives its time, and the closed one still gives nothing.
        last = _fact(facts, _row(third_x))
        assert last.held_before_evaluated_at == second and r.evaluation_completed_at(last) == second
        assert (last.pain, _record(docs, _row(third_x))["currentRating"]) == ("N2", 2)
        # The fixed exposure is still the one Remediated record.
        remediated = [row for row in docs.vdt["vulnerabilities"] if row.get("finalDisposition") == "Remediated"]
        assert [row["providerTrackingId"] for row in remediated] == [_tid(_row(fixed))]


class TestAChain:
    """A move, then a supersession: the last exposure takes the earliest time on the whole path. Made by hand, as the
    twice-replaced chain in the supersession tests is."""

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-10")
    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-6")
    def test_a_move_then_a_supersession_takes_the_earliest_of_all_three(self, algo: Any) -> None:
        start = datetime.now(UTC) - timedelta(seconds=1)
        vuln = g.node(VULN, {"vuln_id": CVE, "title": "widget flaw"})
        moved = g.finding("chain-tools", first_detected_at=DETECTED)
        stays = g.finding("chain-widget", first_detected_at=DETECTED)
        for found in (moved, stays):
            create_edge(found, vuln, CONCERNS)
        # A source exposure of both findings, evaluated first.
        source = g.exposure(stays, opened_at=DETECTED, finding_source_key=CVE, component_ref=stream_ref("widget"))
        held = create_edge(source, moved, g.EXPOSES)
        assert is_source_exposure(_row(source).component_ref)
        first = datetime.now(UTC)
        _evaluate(_row(source), "N4", first)

        # The move: the finding gets an exposure of its own, then the source loses its edge and stays open. Each
        # exposure is made in a batch of its own, as a later collector run would make it: edges one batch made were
        # made together, and a test's writes otherwise share one batch.
        with batch_ctx():
            binary = g.exposure(moved, opened_at=DETECTED, component_ref="binary")
        assert delete_edge_by_entity(held.entity_id).success
        second = datetime.now(UTC)
        _evaluate(_row(binary), "N3", second)

        # The supersession: that exposure is re-keyed while the finding is still open.
        with batch_ctx():
            last = g.exposure(moved, opened_at=DETECTED, component_ref="rekeyed")
        assert patch_node(binary.pk, {"status": "closed"}).success
        create_edge(binary, last, SUPERSEDED_EDGE)
        third = datetime.now(UTC)
        assert first < second < third
        _evaluate(_row(last), "N2", third)
        g.on_one_host("vm-chain", source, binary, last)

        facts, docs = _report(start)
        found = _fact(facts, _row(last))
        assert found.evaluated_at == third and found.pain == "N2"
        assert found.predecessor_evaluated_at == second and found.held_before_evaluated_at == first
        assert r.evaluation_completed_at(found) == first
        row = _record(docs, _row(last))
        assert row["evaluationCompletedAt"] == r.instant(first) and row["currentRating"] == 2
        # It names the exposure it replaced, and not the one that only held the finding before.
        assert found.replaces == (_tid(_row(binary)),)
        assert _tid(_row(source)) not in row["supplementaryRiskInformation"]
        assert docs.superseded == {_tid(_row(binary)): (_tid(_row(last)),)}
        # The source exposure, still open with its other finding, keeps its own time.
        kept = _fact(facts, _row(source))
        assert kept.held_before_evaluated_at is None and r.evaluation_completed_at(kept) == first
        assert Edge.objects.filter(edge_type=g.EXPOSES, from_entity_id=source.pk).count() == 1
