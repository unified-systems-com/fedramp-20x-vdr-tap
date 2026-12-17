"""One exposure per vulnerability per source package (`req-fedramp-20x-vdr-exposure-7` to `-10`, `-vex-10`,
`-exposure-collector-7`).

George, Q197, 2026-12-17: count a vulnerability once per source package, not once per installed binary, where the grid
states the source, and never on a guess. Each test builds hosts with an operating system, installed rpm packages
carrying open findings, and compliance_core VEX statements, with the real types, and runs the exposure collector end to
end. The scenario is the one in Issue# 105 - vuln-mosaic-tap (invented): CVE-2099-0010 detected against `widget` and
`widget-tools`, both built from source `widget`.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import tap_plugin.compliance_core.models as compliance  # noqa: F401 - trigger model registration
import tap_plugin.computing_core.models as computing  # noqa: F401 - trigger model registration
import tap_plugin.fedramp_20x_vdr.models as vdr  # noqa: F401 - trigger model registration
from tap_plugin.fedramp_20x_vdr import exposures
from tap_plugin.fedramp_20x_vdr.exposures import is_source_exposure, node_ref, open_exposure_rows
from tap_plugin.fedramp_20x_vdr.models import VdrExposure
from tap_plugin.fedramp_20x_vdr.searches import vex
from tap_plugin.fedramp_20x_vdr.searches.reach import reach_rows
from tap_plugin.fedramp_20x_vdr.tests._report import summary_of
from tap_plugin.fedramp_20x_vdr.tests.test_vdr_exposures import _collector, _run

from tap.pytest_harness import isolated_registry
from tap_cares.registry import collector_registry

from tap_grid.models import Edge, Entity
from tap_grid.services import create_edge, create_node, patch_node

CC = "compliance_core__"
C = "computing_core__"
SCOPED = "SCOPED_TO_COMPLIANCE_VEX_PRODUCT__compliance_core"
ASSESSES = "ASSESSES_COMPLIANCE_VULNERABILITY__compliance_core"
HOST_TYPE = "dimension:tap.computing.host_type"
CVE = "CVE-2099-0010"

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


@pytest.fixture
def isolate_collector_registry() -> Iterator[None]:
    with isolated_registry(collector_registry):
        yield


def _node(type_slug: str, payload: dict[str, Any], dimensions: dict[str, str] | None = None) -> Entity:
    made = create_node(type_slug, payload, dimensions=dimensions)
    assert made.success, made.errors
    return Entity.objects.get(pk=made.entity_id)


def stream_key(name: str, distro: str = "amzn2023", repository: str = "core") -> dict[str, str]:
    return {"ecosystem": "rpm", "distro": distro, "repository": repository, "name": name}


def stream_ref(name: str, distro: str = "amzn2023") -> str:
    return node_ref(C + "package_stream", stream_key(name, distro))


def host_ref(stable_id: str) -> str:
    return node_ref(C + "host", {HOST_TYPE: "assert", "stable_id": stable_id})


class Estate:
    def __init__(self) -> None:
        self.vuln = _node(CC + "compliance_vulnerability", {"vuln_id": CVE, "title": "widget flaw"})
        self.other_vuln = _node(CC + "compliance_vulnerability", {"vuln_id": "CVE-2099-0011", "title": "other"})
        self.n = 0
        self.streams: dict[tuple[str, str], Entity] = {}

    def host(self, stable_id: str, os: tuple[str, str] = ("amzn", "2023")) -> Entity:
        self.n += 1
        host = _node(C + "host", {"stable_id": stable_id, "kind": "virtual_machine"}, {"tap.computing.host_type": "assert"})
        os_node = _node(C + "operating_system", {"os_id": os[0], "version_id": os[1], "build_id": f"b{self.n}"})
        create_edge(host, os_node, "RUNS_OPERATING_SYSTEM__computing_core")
        return host

    def package(self, name: str, *hosts: Entity, version: str = "1.9-1.amzn2023", sources: tuple[str, ...] = ()) -> Entity:
        package = _node(C + "package", {"ecosystem": "rpm", "distro": "amzn", "name": name, "version": version})
        for host in hosts:
            create_edge(host, package, "INSTALLS_PACKAGE__computing_core")
        for source in sources:
            src = _node(C + "source_package", {"ecosystem": "rpm", "distro": "amzn", "name": source, "version": version})
            create_edge(package, src, "DERIVES_FROM_SOURCE_PACKAGE__computing_core")
        return package

    def finding(self, package: Entity, host: Entity, key: str, *, detected: str | None = None) -> Entity:
        payload: dict[str, Any] = {"source": "t", "source_key": key, "name": key, "status": "open"}
        if detected:
            payload["first_detected_at"] = detected
        finding = _node(CC + "compliance_finding", payload)
        create_edge(finding, self.vuln, "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core")
        create_edge(package, finding, "CARRIES_COMPLIANCE_FINDING__compliance_core")
        create_edge(finding, host, "FOUND_ON_COMPLIANCE_TARGET__compliance_core")
        return finding

    def stream(self, name: str, distro: str = "amzn2023") -> Entity:
        if (name, distro) not in self.streams:
            self.streams[(name, distro)] = _node(C + "package_stream", stream_key(name, distro))
        return self.streams[(name, distro)]

    def statement(self, stream: Entity, status: str = "fixed", *, vuln: Entity | None = None, **extra: Any) -> Entity:
        self.n += 1
        payload = {"source": "vm", "source_key": f"s{self.n}", "name": f"s{self.n}", "state": "current", "status": status,
                   "author": "Example Linux", **extra}  # fmt: skip
        statement = _node(CC + "compliance_vex_statement", payload)
        create_edge(statement, stream, SCOPED, {"role": "product", "locator": f"rpm:{stream.name}"})
        create_edge(statement, vuln or self.vuln, ASSESSES)
        return statement

    def scenario(self, stable_id: str = "vm-a") -> tuple[Entity, Entity, Entity, Entity, Entity]:
        """The issue's scenario on one host: widget and widget-tools, each with its own finding of CVE-2099-0010."""
        host = self.host(stable_id)
        widget = self.package("widget", host)
        tools = self.package("widget-tools", host)
        return host, widget, tools, self.finding(widget, host, f"{stable_id}-widget"), self.finding(tools, host, f"{stable_id}-tools")

    def fixed_widget(self, *names: str) -> Entity:
        return self.statement(
            self.stream("widget"), action_statement="ELSA-2099-0010", binary_packages=list(names or ("widget", "widget-tools"))
        )


def _rows(finding: Entity) -> list[dict[str, Any]]:
    return [r for r in reach_rows() if r["finding_id"] == str(finding.pk)]


def _row(finding: Entity) -> dict[str, Any]:
    (row,) = _rows(finding)
    return row


def _open() -> list[VdrExposure]:
    return sorted(VdrExposure.objects.filter(status="open"), key=lambda x: (x.finding_source_key, x.component_ref))


def _targets(x: VdrExposure, edge_type: str) -> list[str]:
    return sorted(str(t) for t in Edge.objects.filter(from_entity_id=x.entity_id, edge_type=edge_type).values_list("to_entity_id", flat=True))


class TestTheIssueScenario:
    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-7")
    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-3")
    def test_widget_and_widget_tools_are_one_exposure_keyed_on_the_widget_stream(self, isolate_collector_registry: Any) -> None:
        e = Estate()
        _host, widget, tools, f_widget, f_tools = e.scenario()
        e.fixed_widget()
        collector = _collector()
        _run(collector)
        (x,) = _open()
        assert (x.finding_source, x.finding_source_key, x.component_ref) == ("t", CVE, stream_ref("widget"))
        assert (x.owner_kind, x.owner_ref, x.container_ref) == ("host", host_ref("vm-a"), "")
        assert is_source_exposure(x.component_ref)
        assert _targets(x, exposures.EXPOSES_EDGE) == sorted([str(f_widget.pk), str(f_tools.pk)])
        assert _targets(x, exposures.AFFECTS_EDGE) == sorted([str(widget.pk), str(tools.pk)])
        assert Entity.objects.get(pk=x.entity_id).name == f"{CVE} on {_host.name}"
        job = _run(collector)
        assert "No changes" in summary_of(job), "a second run with nothing changed emits nothing"

    @pytest.mark.spec("req-fedramp-20x-vdr-vex-10")
    def test_the_binary_joins_its_sources_stream_and_cites_its_statements(self) -> None:
        e = Estate()
        *_, f_widget, f_tools = e.scenario()
        fixed = e.fixed_widget()
        tools = _row(f_tools)
        assert tools["vex_stream"] == stream_key("widget") == tools["source_stream"]
        assert tools["source_route"] == vex.ROUTE_FIXED_STATEMENT and tools["source_unknown_reason"] is None
        assert [s["statement_id"] for s in tools["vex"]] == [str(fixed.pk)]
        assert tools["binary"]["name"] == "widget-tools" and tools["binary"]["version"] == "1.9-1.amzn2023"
        assert _row(f_widget)["source_stream"] == stream_key("widget")

    @pytest.mark.spec("req-fedramp-20x-vdr-vex-10")
    def test_a_statement_that_is_not_current_fixed_on_this_vulnerability_and_token_names_nothing(self) -> None:
        e = Estate()
        *_, f_tools = e.scenario()
        names = {"binary_packages": ["widget", "widget-tools"]}
        e.statement(e.stream("widget"), state="withdrawn", **names)
        e.statement(e.stream("widget"), "affected")
        e.statement(e.stream("widget"), vuln=e.other_vuln, **names)
        e.statement(e.stream("widget", "amzn2"), **names)
        e.statement(e.stream("widget"), binary_packages=[])
        row = _row(f_tools)
        assert row["source_stream"] is None and row["source_unknown_reason"] == vex.NO_SOURCE
        assert row["vex_stream"] == stream_key("widget-tools")

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-10")
    def test_open_exposure_rows_name_the_binaries_and_every_finding(self, isolate_collector_registry: Any) -> None:
        e = Estate()
        _host, widget, tools, f_widget, f_tools = e.scenario()
        e.fixed_widget()
        _run(_collector())
        (row,) = open_exposure_rows()
        assert row["source"] is True and row["in_reach"] is True and row["merged"] == 2
        assert row["finding_ids"] == sorted([str(f_widget.pk), str(f_tools.pk)])
        assert row["finding_id"] == row["finding_ids"][0]
        assert [(b["name"], b["version"], b["id"]) for b in row["binaries"]] == [
            ("widget", "1.9-1.amzn2023", str(widget.pk)),
            ("widget-tools", "1.9-1.amzn2023", str(tools.pk)),
        ]
        assert row["source_stream"] == stream_key("widget") and row["source_unknown_reason"] is None
        assert row["component_id"] is None and row["owner_kind"] == "host"
        assert sorted((m["finding_id"], m["component_id"]) for m in row["members"]) == sorted(
            [(str(f_widget.pk), str(widget.pk)), (str(f_tools.pk), str(tools.pk))]
        )
        # Scoped to one finding, the source exposure is still read whole.
        (scoped,) = open_exposure_rows(finding_id=str(f_tools.pk))
        assert scoped["finding_ids"] == row["finding_ids"] and scoped["binaries"] == row["binaries"]


class TestTheEdgeRoute:
    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-8")
    def test_two_binaries_drawn_to_one_source_are_one_exposure(self, isolate_collector_registry: Any) -> None:
        e = Estate()
        host = e.host("vm-a")
        devel = e.package("widget-devel", host, sources=("widget",))
        tools = e.package("widget-tools", host, sources=("widget",))
        e.finding(devel, host, "devel")
        e.finding(tools, host, "tools")
        _run(_collector())
        (x,) = _open()
        assert (x.finding_source_key, x.component_ref) == (CVE, stream_ref("widget"))
        assert _targets(x, exposures.AFFECTS_EDGE) == sorted([str(devel.pk), str(tools.pk)])
        (row,) = open_exposure_rows()
        assert row["source_route"] == vex.ROUTE_DERIVES

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-8")
    def test_the_edge_and_an_agreeing_statement_are_one_source(self) -> None:
        e = Estate()
        host = e.host("vm-a")
        tools = e.package("widget-tools", host, sources=("widget",))
        finding = e.finding(tools, host, "tools")
        e.fixed_widget()
        row = _row(finding)
        assert row["source_stream"] == stream_key("widget") and row["source_route"] == vex.ROUTE_DERIVES


class TestNeverOnAGuess:
    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-9")
    def test_two_sources_statements_naming_one_binary_do_not_collapse(self, isolate_collector_registry: Any) -> None:
        e = Estate()
        *_, f_widget, f_tools = e.scenario()
        e.fixed_widget()
        e.statement(e.stream("gadget"), binary_packages=["gadget", "widget-tools"])
        assert _row(f_tools)["source_unknown_reason"] == vex.BINARY_AMBIGUOUS
        assert _row(f_tools)["source_stream"] is None
        _run(_collector())
        keys = sorted((x.finding_source_key, x.component_ref) for x in _open())
        assert len(keys) == 2
        assert (CVE, stream_ref("widget")) in keys, "widget itself is named by one source only"
        assert ("vm-a-tools", node_ref(C + "package", {"ecosystem": "rpm", "distro": "amzn", "name": "widget-tools",
                                                       "version": "1.9-1.amzn2023"})) in keys  # fmt: skip
        rows = {tuple(r["finding_ids"]): r for r in open_exposure_rows()}
        assert rows[(str(f_tools.pk),)]["source_unknown_reason"] == vex.BINARY_AMBIGUOUS
        assert rows[(str(f_tools.pk),)]["source"] is False
        assert rows[(str(f_widget.pk),)]["source"] is True

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-9")
    def test_two_source_names_by_edge_and_a_conflict_say_why(self) -> None:
        e = Estate()
        host = e.host("vm-a")
        split = e.finding(e.package("widget-tools", host, sources=("widget", "gadget")), host, "split")
        assert _row(split)["source_unknown_reason"] == vex.SOURCE_AMBIGUOUS
        conflict = e.finding(e.package("widget-libs", host, sources=("gadget",)), host, "conflict")
        e.fixed_widget("widget", "widget-libs")
        row = _row(conflict)
        assert row["source_unknown_reason"] == vex.SOURCE_CONFLICT and row["source_stream"] is None
        assert row["vex_stream"] == stream_key("gadget"), "the join reads the edge's source, as before"

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-9")
    def test_no_source_known_keeps_one_exposure_per_binary_with_the_reason(self, isolate_collector_registry: Any) -> None:
        e = Estate()
        *_, f_widget, f_tools = e.scenario()
        unmapped = e.host("vm-u", ("ubuntu", "24.04"))
        f_unmapped = e.finding(e.package("widget", unmapped, sources=("widget",)), unmapped, "unmapped")
        _run(_collector())
        assert {x.finding_source_key for x in _open()} == {"vm-a-widget", "vm-a-tools", "unmapped"}
        assert not any(is_source_exposure(x.component_ref) for x in _open())
        reasons = {r["finding_id"]: r["source_unknown_reason"] for r in open_exposure_rows()}
        assert reasons == {str(f_widget.pk): vex.NO_SOURCE, str(f_tools.pk): vex.NO_SOURCE, str(f_unmapped.pk): vex.DISTRO_NOT_MAPPED}
        assert set(vex.SOURCE_UNKNOWN_REASONS) >= {*vex.UNJOINED_REASONS, "binary_ambiguous", "source_conflict", "no_source"}


class TestHostsStayApart:
    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-10")
    def test_the_scenario_on_two_hosts_is_two_exposures(self, isolate_collector_registry: Any) -> None:
        e = Estate()
        e.scenario("vm-a")
        e.scenario("vm-b")
        e.fixed_widget()
        _run(_collector())
        got = sorted((x.component_ref, x.owner_ref) for x in _open())
        assert got == sorted([(stream_ref("widget"), host_ref("vm-a")), (stream_ref("widget"), host_ref("vm-b"))])
        assert all(len(_targets(x, exposures.EXPOSES_EDGE)) == 2 for x in _open())


class TestTheCollectorKeepsItEqual:
    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-collector-7")
    def test_it_closes_only_when_the_last_finding_resolves(self, isolate_collector_registry: Any) -> None:
        e = Estate()
        *_, f_widget, f_tools = e.scenario()
        e.fixed_widget()
        collector = _collector()
        _run(collector)
        (x,) = _open()
        assert patch_node(f_widget.pk, {"status": "resolved"}).success
        job = _run(collector)
        assert "No changes" in summary_of(job)
        assert [y.entity_id for y in _open()] == [x.entity_id]
        assert patch_node(f_tools.pk, {"status": "resolved"}).success
        _run(collector)
        assert _open() == []
        assert VdrExposure.objects.get(entity_id=x.entity_id).status == "closed"

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-10")
    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-collector-7")
    def test_a_third_binary_joins_the_held_exposure(self, isolate_collector_registry: Any) -> None:
        e = Estate()
        host, *_ = e.scenario()
        e.fixed_widget("widget", "widget-tools", "widget-headers")
        collector = _collector()
        _run(collector)
        (x,) = _open()
        headers = e.package("widget-headers", host)
        f_headers = e.finding(headers, host, "vm-a-headers")
        job = _run(collector)
        assert job.report["counts"]["component"]["new"] == 0 and job.report["counts"]["component"]["closed"] == 0
        assert job.report["counts"]["component"]["edges_added"] == 2
        assert [y.entity_id for y in _open()] == [x.entity_id]
        assert str(f_headers.pk) in _targets(x, exposures.EXPOSES_EDGE)
        assert str(headers.pk) in _targets(x, exposures.AFFECTS_EDGE)
        assert "No changes" in summary_of(_run(collector))

    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-collector-7")
    def test_a_withdrawn_statement_re_keys_to_one_exposure_per_binary(self, isolate_collector_registry: Any) -> None:
        e = Estate()
        e.scenario()
        statement = e.fixed_widget()
        collector = _collector()
        _run(collector)
        (source,) = _open()
        assert patch_node(statement.pk, {"state": "withdrawn"}).success
        _run(collector)
        assert VdrExposure.objects.get(entity_id=source.entity_id).status == "closed"
        assert {x.finding_source_key for x in _open()} == {"vm-a-widget", "vm-a-tools"}


class TestAPartialReKey:
    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-collector-7")
    def test_a_binary_that_leaves_its_source_is_counted_once(self, isolate_collector_registry: Any) -> None:
        from tap_plugin.fedramp_20x_vdr.report.grid import exposure_facts

        e = Estate()
        _host, widget, tools, f_widget, f_tools = e.scenario()
        statement = e.fixed_widget()
        collector = _collector()
        _run(collector)
        (source,) = _open()
        assert patch_node(statement.pk, {"binary_packages": ["widget"]}).success
        job = _run(collector)
        assert job.report["counts"]["component"]["edges_moved"] == 2
        assert VdrExposure.objects.get(entity_id=source.entity_id).status == "open"
        assert _targets(source, exposures.EXPOSES_EDGE) == [str(f_widget.pk)]
        assert _targets(source, exposures.AFFECTS_EDGE) == [str(widget.pk)]
        binary = [x for x in _open() if x.entity_id != source.entity_id]
        assert [x.finding_source_key for x in binary] == ["vm-a-tools"]
        assert _targets(binary[0], exposures.AFFECTS_EDGE) == [str(tools.pk)]
        facts = exposure_facts("algo", datetime.now(UTC) + timedelta(seconds=1), db_alias="default")
        assert sorted(f.key["finding_source_key"] for f in facts) == sorted([CVE, "vm-a-tools"])
        assert "No changes" in summary_of(_run(collector))


class TestTheReport:
    @pytest.mark.spec("req-fedramp-20x-vdr-exposure-7")
    def test_one_record_detected_at_the_earliest_and_an_exception_must_cover_every_open_finding(
        self, isolate_collector_registry: Any
    ) -> None:
        from tap_plugin.fedramp_20x_vdr.report.grid import exposure_facts
        from tap_plugin.fedramp_20x_vdr.tests.test_vdr_report_action import _except

        e = Estate()
        host = e.host("vm-a")
        widget = e.package("widget", host)
        tools = e.package("widget-tools", host)
        f_widget = e.finding(widget, host, "w", detected="2099-01-05T00:00:00+00:00")
        f_tools = e.finding(tools, host, "t", detected="2099-01-02T00:00:00+00:00")
        e.fixed_widget()
        _run(_collector())
        now = datetime.now(UTC) + timedelta(seconds=1)
        (facts,) = exposure_facts("algo", now, db_alias="default")
        assert facts.open and facts.detected_at == datetime(2099, 1, 2, tzinfo=UTC)
        assert facts.key["finding_source_key"] == CVE and facts.key["component_ref"] == stream_ref("widget")
        assert {s["status"] for s in facts.vex} == {"fixed"}
        _except(f_widget, "accepted-risk")
        (facts,) = exposure_facts("algo", datetime.now(UTC) + timedelta(seconds=1), db_alias="default")
        assert facts.exceptions == (), "an exception on one binary's finding does not settle the source's exposure"
        _except(f_tools, "accepted-risk")
        (facts,) = exposure_facts("algo", datetime.now(UTC) + timedelta(seconds=1), db_alias="default")
        assert facts.exceptions == (), "two exceptions, each on one finding, are not one that covers both"
        # The same exception made to cover the other binary's finding too: now it covers every open finding.
        from tap_plugin.compliance_core.models import ComplianceExceptionInstance

        instance = ComplianceExceptionInstance.objects.get(source_key=f"i-{f_widget.pk}")
        create_edge(instance.entity, f_tools, "COVERS_COMPLIANCE_FINDING__compliance_core")
        (facts,) = exposure_facts("algo", datetime.now(UTC) + timedelta(seconds=1), db_alias="default")
        assert [x.kind for x in facts.exceptions] == ["accepted-risk"]

    @pytest.mark.spec("req-fedramp-20x-vdr-mapping-15")
    def test_a_finding_that_joined_after_the_report_instant_is_not_in_it(self, isolate_collector_registry: Any) -> None:
        from tap_plugin.fedramp_20x_vdr.report.grid import exposure_facts

        e = Estate()
        host, *_ = e.scenario()
        for f in Entity.objects.filter(entity_type=CC + "compliance_finding"):
            assert patch_node(f.pk, {"first_detected_at": "2099-01-05T00:00:00+00:00"}).success
        e.fixed_widget("widget", "widget-tools", "widget-headers")
        collector = _collector()
        _run(collector)
        instant = datetime.now(UTC) + timedelta(milliseconds=1)
        e.finding(e.package("widget-headers", host), host, "vm-a-headers", detected="2099-01-01T00:00:00+00:00")
        _run(collector)
        (then,) = exposure_facts("algo", instant, db_alias="default")
        assert then.detected_at == datetime(2099, 1, 5, tzinfo=UTC), "the later finding is not in the earlier report"
        (now,) = exposure_facts("algo", datetime.now(UTC) + timedelta(seconds=1), db_alias="default")
        assert now.detected_at == datetime(2099, 1, 1, tzinfo=UTC)
