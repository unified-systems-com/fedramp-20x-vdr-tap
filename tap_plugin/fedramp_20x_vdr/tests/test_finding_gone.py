"""An exposure whose finding is gone (`req-fedramp-20x-vdr-supersession-9`; Issue# 130 - fedramp-20x-vdr-tap).

The exposure collector also closes an exposure when its finding is deleted, or stays open and loses its vulnerability.
Nothing replaced it and nothing was fixed, so it is not remediated: the report leaves it out of all three documents and
lists it with a reason, `finding_deleted` or `finding_unlinked` (George, Q456). The reading is derived at the report
instant and nothing is stored. Every value is invented (CVE-2099).
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from tap_plugin.compliance_core.models import ComplianceFinding
from tap_plugin.fedramp_20x_vdr.exposures import is_source_exposure
from tap_plugin.fedramp_20x_vdr.models import VdrExposure
from tap_plugin.fedramp_20x_vdr.report import records as r
from tap_plugin.fedramp_20x_vdr.report.grid import exposure_facts
from tap_plugin.fedramp_20x_vdr.supersession import (
    FINDING_DELETED,
    FINDING_GONE_REASONS,
    FINDING_UNLINKED,
    finding_gone,
    finding_gone_exposures,
    superseded_exposures,
)
from tap_plugin.fedramp_20x_vdr.tests import grid as g
from tap_plugin.fedramp_20x_vdr.tests.test_source_exposure import CVE, Estate, _open
from tap_plugin.fedramp_20x_vdr.tests.test_supersession import (
    DETECTED,
    T0,
    _docs,
    _marks,
    _remediated,
    _report,
    _tf,
    _tid,
)
from tap_plugin.fedramp_20x_vdr.tests.test_vdr_exposures import World, _collector, _run

from tap.pytest_harness import isolated_registry
from tap_cares.registry import collector_registry

from tap_grid.models import Edge, Entity
from tap_grid.services import create_edge, delete_edge_by_entity, delete_node, patch_node

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])

VULN = "compliance_core__compliance_vulnerability"
CONCERNS = "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core"


@pytest.fixture
def isolate_collector_registry() -> Iterator[None]:
    with isolated_registry(collector_registry):
        yield


def _one_binary(e: Estate) -> Entity:
    """A host with one installed package and one open finding of CVE-2099-0010 on it: one exposure."""
    host = e.host("vm-a")
    return e.finding(e.package("widget", host), host, "vm-a-widget", detected=DETECTED)


def _delete(finding: Entity) -> None:
    assert delete_node(finding.pk).success


def _unlink(finding: Entity) -> None:
    """The finding stays open and loses its vulnerability."""
    edges = list(Edge.objects.filter(edge_type=CONCERNS, from_entity_id=finding.pk))
    assert edges
    for edge in edges:
        assert delete_edge_by_entity(edge.entity_id).success


def _set(finding: Entity, status: str, **fields: Any) -> None:
    assert patch_node(finding.pk, {"status": status, **fields}).success


def _leave(finding: Entity, how: str) -> None:
    if how == "deleted":
        _delete(finding)
    elif how == "unlinked":
        _unlink(finding)
    elif how == "resolved":
        _set(finding, "resolved")
    else:
        _set(finding, "withdrawn", withdrawal_reason="ignored_at_source")


def _status(x: VdrExposure) -> str:
    return VdrExposure.objects.get(entity_id=x.entity_id).status


def _as_of(instant: datetime, start: datetime) -> tuple[list[r.ExposureFacts], r.Documents]:
    facts = exposure_facts("algo", instant, db_alias="default")
    return facts, _docs(facts, start, instant)


class TestTheRule:
    """`supersession.finding_gone`, as a table: `(status at the close, linked at the close)` for each finding."""

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-9")
    @pytest.mark.parametrize(
        ("findings", "expected"),
        [
            ({}, FINDING_DELETED),  # every finding deleted: no edge is left
            ({"f": ("open", False)}, FINDING_UNLINKED),
            ({"f": ("open", True)}, None),  # open and linked at the close: it closed for another reason
            ({"f": ("resolved", False)}, None),  # it left open by a fix
            ({"f": ("resolved", True)}, None),
            ({"f": ("withdrawn", False)}, None),
            ({"f": ("resolved", True), "g": ("open", False)}, FINDING_UNLINKED),  # mixed
            ({"f": ("resolved", True), "g": ("withdrawn", True)}, None),
        ],
    )
    def test_the_reason_or_none(self, findings: dict[str, tuple[Any, bool]], expected: str | None) -> None:
        assert finding_gone(findings) == expected

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-9")
    def test_the_reasons_are_the_two_documented_values(self) -> None:
        assert (FINDING_DELETED, FINDING_UNLINKED) == ("finding_deleted", "finding_unlinked")
        assert FINDING_GONE_REASONS == (FINDING_DELETED, FINDING_UNLINKED)


class TestTheRecords:
    """The pure mapping (`report.records`): a disposition of its own, beside withdrawn, in no document."""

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
            "open": False,
            "detected_at": datetime(2026, 12, 1, tzinfo=UTC),
            "created_at": datetime(2026, 12, 1, tzinfo=UTC),
            "detection_source": "scanner",
            "finding_name": "n",
            "closed_at": T0,
            "finding_gone_at": T0,
            "finding_gone_reason": FINDING_DELETED,
        }
        return r.ExposureFacts(**{**base, **over})

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-19")
    def test_it_is_its_own_disposition_and_never_remediated(self) -> None:
        at = datetime(2026, 12, 10, tzinfo=UTC)
        assert r.disposition(self._facts(), at, _tf()) == r.Disposition(r.FINDING_GONE, since=T0)

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-19")
    def test_superseded_a_false_positive_and_withdrawn_come_first(self) -> None:
        at = datetime(2026, 12, 10, tzinfo=UTC)
        false_positive = r.ExceptionFacts(kind="false-positive", justification=None, description="x", in_force_since=T0)
        assert r.disposition(self._facts(superseded_at=T0), at, _tf()).value == r.SUPERSEDED
        assert r.disposition(self._facts(exceptions=(false_positive,)), at, _tf()).value == r.FALSE_POSITIVE
        assert r.disposition(self._facts(withdrawn_at=T0), at, _tf()).value == r.WITHDRAWN

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-19")
    def test_it_is_left_out_of_every_document_and_listed_with_its_reason(self) -> None:
        at = datetime(2026, 12, 10, tzinfo=UTC)
        deleted = self._facts()
        unlinked = self._facts(key=dict(self.KEY, finding_source_key="k2"), finding_gone_reason=FINDING_UNLINKED)
        fixed = self._facts(key=dict(self.KEY, finding_source_key="k3"), finding_gone_at=None, finding_gone_reason=None)
        docs = _docs([deleted, unlinked, fixed], T0 - timedelta(days=1), at)
        everything = json.dumps(docs.by_kind())
        for out in (deleted, unlinked):
            assert r.tracking_id(out.key) not in everything
        assert docs.finding_gone == {
            r.tracking_id(deleted.key): FINDING_DELETED,
            r.tracking_id(unlinked.key): FINDING_UNLINKED,
        }
        assert docs.withdrawn == {} and docs.superseded == {}
        # The one that was fixed is still the one Remediated record.
        assert [row["providerTrackingId"] for row in _remediated(docs.vdt["vulnerabilities"])] == [
            r.tracking_id(fixed.key)
        ]
        assert len(docs.mrh["activeVulnerabilities"]) == 1


class TestTheCollectorClosesItAndTheReportLeavesItOut:
    """End to end: the exposure collector closes the exposure, and the report reads why."""

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-9")
    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-19")
    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-15")
    def test_every_finding_deleted_is_left_out_as_finding_deleted(self, isolate_collector_registry: Any) -> None:
        start = datetime.now(UTC) - timedelta(seconds=1)
        e = Estate()
        finding = _one_binary(e)
        collector = _collector()
        _run(collector)
        (x,) = _open()
        before = datetime.now(UTC)

        _delete(finding)
        _run(collector)
        assert _status(x) == "closed" and _marks() == {}

        facts, docs = _report(start)
        (found,) = facts
        assert (found.open, found.finding_gone_reason) == (False, FINDING_DELETED)
        assert found.finding_gone_at is not None and found.superseded_at is None
        everything = json.dumps(docs.by_kind())
        assert _tid(x) not in everything and "Remediated" not in everything
        assert docs.finding_gone == {_tid(x): FINDING_DELETED}
        assert docs.withdrawn == {} and docs.superseded == {}
        # A reader of current state is told the same, and it is not superseded.
        assert finding_gone_exposures(db_alias="default") == {str(x.entity_id): FINDING_DELETED}
        assert superseded_exposures(db_alias="default") == {}

        # As of an instant before the deletion: the exposure is open, with its finding and its vulnerability.
        facts, docs = _as_of(before, start)
        (found,) = facts
        assert found.open and found.finding_gone_at is None
        assert (found.finding_name, found.cve_ids) == ("vm-a-widget", (CVE,))
        (row,) = docs.vdt["vulnerabilities"]
        assert row["providerTrackingId"] == _tid(x) and "finalDisposition" not in row
        assert docs.finding_gone == {}

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-9")
    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-19")
    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-15")
    def test_an_open_finding_with_no_vulnerability_is_left_out_as_finding_unlinked(
        self, isolate_collector_registry: Any
    ) -> None:
        start = datetime.now(UTC) - timedelta(seconds=1)
        e = Estate()
        finding = _one_binary(e)
        collector = _collector()
        _run(collector)
        (x,) = _open()
        before = datetime.now(UTC)

        _unlink(finding)
        _run(collector)
        assert _status(x) == "closed" and _marks() == {}
        assert ComplianceFinding.objects.get(entity_id=finding.pk).status == "open"

        facts, docs = _report(start)
        (found,) = facts
        assert (found.open, found.finding_gone_reason) == (False, FINDING_UNLINKED)
        everything = json.dumps(docs.by_kind())
        assert _tid(x) not in everything and "Remediated" not in everything
        assert docs.finding_gone == {_tid(x): FINDING_UNLINKED}
        assert finding_gone_exposures(db_alias="default") == {str(x.entity_id): FINDING_UNLINKED}
        assert superseded_exposures(db_alias="default") == {}

        # As of an instant before the link was removed: open, and the vulnerability is still cited.
        facts, docs = _as_of(before, start)
        (found,) = facts
        assert found.open and found.finding_gone_at is None and found.cve_ids == (CVE,)
        assert [row["providerTrackingId"] for row in docs.vdt["vulnerabilities"]] == [_tid(x)]
        assert docs.finding_gone == {}

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-9")
    def test_a_fix_is_still_remediated(self, isolate_collector_registry: Any) -> None:
        start = datetime.now(UTC) - timedelta(seconds=1)
        e = Estate()
        finding = _one_binary(e)
        collector = _collector()
        _run(collector)
        (x,) = _open()

        _set(finding, "resolved")
        _run(collector)
        assert _status(x) == "closed"

        facts, docs = _report(start)
        (found,) = facts
        assert found.finding_gone_at is None and found.finding_gone_reason is None
        assert [row["providerTrackingId"] for row in _remediated(docs.vdt["vulnerabilities"])] == [_tid(x)]
        assert docs.finding_gone == {}
        assert finding_gone_exposures(db_alias="default") == {}

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-9")
    def test_an_unlinked_finding_closes_both_its_exposures_and_neither_is_superseded(
        self, isolate_collector_registry: Any
    ) -> None:
        """Two containers run one image: two exposures of one finding close together. History alone would call the
        first one replaced by the second, since it cannot see the vulnerability link."""
        start = datetime.now(UTC) - timedelta(seconds=1)
        w = World()
        package = w.package("openssl")
        image = w.image_with(package)
        w.container("a", image)
        w.container("b", image)
        finding = w.finding(package, "f1")
        collector = _collector()
        _run(collector)
        old = _open()
        assert len(old) == 2

        _unlink(finding)
        _run(collector)
        assert {_status(x) for x in old} == {"closed"} and _marks() == {}

        _facts, docs = _report(start)
        assert docs.finding_gone == dict.fromkeys(sorted(_tid(x) for x in old), FINDING_UNLINKED)
        assert docs.superseded == {} and "Remediated" not in json.dumps(docs.by_kind())
        assert superseded_exposures(db_alias="default") == {}


class TestAVulnerabilityDeletedSinceTheInstant:
    """A report of a past instant cites the vulnerability its finding concerned then, though it is deleted now."""

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-15")
    def test_a_past_dated_report_still_cites_the_vulnerability(self, isolate_collector_registry: Any) -> None:
        start = datetime.now(UTC) - timedelta(seconds=1)
        e = Estate()
        finding = _one_binary(e)
        _run(_collector())
        (x,) = _open()
        facts, _docs_then = _report(start)
        (then,) = facts
        assert then.cve_ids == (CVE,) and then.vulnerabilities
        before = datetime.now(UTC)

        (link,) = Edge.objects.filter(edge_type=CONCERNS, from_entity_id=finding.pk)
        assert delete_node(link.to_entity_id).success

        facts, docs = _as_of(before, start)
        (found,) = facts
        assert found.open and found.finding_gone_at is None
        assert (found.cve_ids, found.vulnerabilities) == ((CVE,), then.vulnerabilities)
        (row,) = docs.vdt["vulnerabilities"]
        assert row["providerTrackingId"] == _tid(x)


class TestTheLinkIsJudgedAtTheClose:
    """A legitimate remediation never turns into a gone finding afterwards: whether the finding concerned a
    vulnerability is read as of the exposure's closing, not as of the report."""

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-9")
    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-15")
    def test_a_link_removed_after_the_close_changes_nothing(self) -> None:
        """An exposure closes while its finding is open and linked, with no other exposure of the finding: it reads
        remediated, as it does today. The finding loses its vulnerability later; the exposure still reads remediated.

        Made by hand. With the collector, a close that leaves the finding open and linked is superseded: the finding
        is still reached another way, so another exposure of it is open (a stopped container's image, say)."""
        start = datetime.now(UTC) - timedelta(seconds=1)
        finding = g.finding("still-linked", first_detected_at=DETECTED)
        create_edge(finding, g.node(VULN, {"vuln_id": CVE, "title": "widget flaw"}), CONCERNS)
        made = g.exposure(finding, opened_at=DETECTED)
        x = VdrExposure.objects.get(entity=made)
        assert patch_node(made.pk, {"status": "closed"}).success
        assert _status(x) == "closed" and _marks() == {}
        assert ComplianceFinding.objects.get(entity_id=finding.pk).status == "open"
        closed = datetime.now(UTC)

        def reads_remediated(facts: list[r.ExposureFacts], docs: r.Documents) -> None:
            (found,) = facts
            assert found.finding_gone_at is None and found.finding_gone_reason is None
            assert [row["providerTrackingId"] for row in _remediated(docs.vdt["vulnerabilities"])] == [_tid(x)]
            assert docs.finding_gone == {}

        reads_remediated(*_report(start))
        assert finding_gone_exposures(db_alias="default") == {}

        _unlink(finding)
        reads_remediated(*_report(start))
        assert finding_gone_exposures(db_alias="default") == {}
        # The report as of the instant before the link was removed still says the same.
        reads_remediated(*_as_of(closed, start))

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-9")
    def test_a_finding_fixed_after_an_unlinked_close_is_still_unlinked(self, isolate_collector_registry: Any) -> None:
        """The other direction: the reading is of the closing, so a later change of the finding does not undo it."""
        start = datetime.now(UTC) - timedelta(seconds=1)
        e = Estate()
        finding = _one_binary(e)
        collector = _collector()
        _run(collector)
        (x,) = _open()
        _unlink(finding)
        _run(collector)
        assert _status(x) == "closed"
        _set(finding, "resolved")
        _facts, docs = _report(start)
        assert docs.finding_gone == {_tid(x): FINDING_UNLINKED}
        assert _remediated(docs.vdt["vulnerabilities"]) == []
        assert finding_gone_exposures(db_alias="default") == {str(x.entity_id): FINDING_UNLINKED}


class TestAFutureInstant:
    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-15")
    def test_a_report_instant_later_than_the_clock_is_refused_naming_both(self) -> None:
        from tap_plugin.fedramp_20x_vdr.report.grid import InstantAfterClock

        later = datetime.now(UTC) + timedelta(hours=1)
        with pytest.raises(InstantAfterClock) as refused:
            exposure_facts("algo", later, db_alias="default")
        assert refused.value.as_of == later and refused.value.clock < later
        assert later.isoformat() in str(refused.value) and refused.value.clock.isoformat() in str(refused.value)


class TestAMixedExposure:
    """A source exposure stands for several findings. The finding that left last decides, as for a withdrawn one: a
    finding still open at the close is read as the last to leave, and a deleted one decides nothing."""

    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-9")
    @pytest.mark.parametrize(
        ("widget", "tools", "expected"),
        [
            ("resolved", "deleted", "remediated"),  # the finding that remains was fixed
            ("resolved", "unlinked", FINDING_UNLINKED),  # one finding still open at the close
            ("deleted", "unlinked", FINDING_UNLINKED),
            ("deleted", "deleted", FINDING_DELETED),  # none remains
            ("withdrawn", "deleted", "withdrawn"),  # the finding that remains decides, as before
        ],
    )
    def test_what_the_findings_did_decides(
        self, isolate_collector_registry: Any, widget: str, tools: str, expected: str
    ) -> None:
        start = datetime.now(UTC) - timedelta(seconds=1)
        e = Estate()
        _host, _widget, _tools, f_widget, f_tools = e.scenario()
        e.fixed_widget()
        collector = _collector()
        _run(collector)
        (source,) = _open()
        assert is_source_exposure(source.component_ref)

        _leave(f_widget, widget)
        _leave(f_tools, tools)
        _run(collector)
        assert _status(source) == "closed" and _marks() == {}

        _facts, docs = _report(start)
        tid = _tid(source)
        remediated = [row["providerTrackingId"] for row in _remediated(docs.vdt["vulnerabilities"])]
        if expected == "remediated":
            assert remediated == [tid] and docs.finding_gone == {} and docs.withdrawn == {}
        elif expected == "withdrawn":
            assert remediated == [] and docs.finding_gone == {} and docs.withdrawn == {tid: "ignored_at_source"}
        else:
            assert remediated == [] and docs.finding_gone == {tid: expected} and docs.withdrawn == {}
            assert tid not in json.dumps(docs.by_kind())
            assert finding_gone_exposures(db_alias="default") == {str(source.entity_id): expected}
