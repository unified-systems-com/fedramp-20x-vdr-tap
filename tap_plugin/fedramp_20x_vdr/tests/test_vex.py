"""Vendor VEX statements on the reach rows (`req-fedramp-20x-vdr-vex`).

Each test builds a host with an operating system, an installed package that carries an open finding, a package stream
and compliance_core VEX statements, through the service layer with the real types.
"""

from __future__ import annotations

import ast
import inspect
from pathlib import Path
from typing import Any

import pytest
import tap_plugin.compliance_core.models as compliance  # noqa: F401 - trigger model registration
import tap_plugin.computing_core.models as computing  # noqa: F401 - trigger model registration
import tap_plugin.fedramp_20x_vdr.models as vdr  # noqa: F401 - trigger model registration
from tap_plugin.computing_core.operating_system_identity import OPERATING_SYSTEM_VERSION_UNKNOWN
from tap_plugin.fedramp_20x_vdr.searches import vex
from tap_plugin.fedramp_20x_vdr.searches.reach import reach_rows

from tap_grid.models import Edge, Entity
from tap_grid.services import create_edge, create_node, delete_node, patch_node

CC = "compliance_core__"
C = "computing_core__"
SCOPED = "SCOPED_TO_COMPLIANCE_VEX_PRODUCT__compliance_core"
ASSESSES = "ASSESSES_COMPLIANCE_VULNERABILITY__compliance_core"

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


def _node(type_slug: str, payload: dict[str, Any], dimensions: dict[str, str] | None = None) -> Entity:
    made = create_node(type_slug, payload, dimensions=dimensions)
    assert made.success, made.errors
    return Entity.objects.get(pk=made.entity_id)


class Estate:
    def __init__(self) -> None:
        self.vuln = _node(CC + "compliance_vulnerability", {"vuln_id": "CVE-2026-7", "title": "t"})
        self.other_vuln = _node(CC + "compliance_vulnerability", {"vuln_id": "CVE-2026-8", "title": "u"})
        self.n = 0

    def host(self, *oses: tuple[str, str]) -> Entity:
        self.n += 1
        host = _node(C + "host", {"stable_id": f"vm-{self.n}", "kind": "virtual_machine"}, {"tap.computing.host_type": "assert"})
        for os_id, version_id in oses:
            os_node = _node(C + "operating_system", {"os_id": os_id, "version_id": version_id, "build_id": f"b{self.n}{os_id}{version_id}"})
            create_edge(host, os_node, "RUNS_OPERATING_SYSTEM__computing_core")
        return host

    def package(self, host: Entity, name: str, *, purl: str | None = None, source: str | None = None) -> Entity:
        self.n += 1
        payload: dict[str, Any] = {"ecosystem": "rpm", "distro": "amzn", "name": name, "version": f"1.{self.n}"}
        if purl:
            payload["purl"] = purl
        package = _node(C + "package", payload)
        create_edge(host, package, "INSTALLS_PACKAGE__computing_core")
        if source:
            src = _node(C + "source_package", {"ecosystem": "rpm", "distro": "amzn", "name": source, "version": f"1.{self.n}"})
            create_edge(package, src, "DERIVES_FROM_SOURCE_PACKAGE__computing_core")
        return package

    def finding(self, component: Entity) -> Entity:
        self.n += 1
        finding = _node(CC + "compliance_finding", {"source": "t", "source_key": f"f{self.n}", "name": "f", "status": "open"})
        create_edge(finding, self.vuln, "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core")
        create_edge(component, finding, "CARRIES_COMPLIANCE_FINDING__compliance_core")
        return finding

    def stream(self, distro: str, name: str, repository: str = "core") -> Entity:
        return _node(C + "package_stream", {"ecosystem": "rpm", "distro": distro, "repository": repository, "name": name})

    def statement(self, stream: Entity, status: str, *, vuln: Entity | None = None, **extra: Any) -> Entity:
        self.n += 1
        payload = {"source": "vm", "source_key": f"s{self.n}", "name": f"s{self.n}", "state": "current", "status": status,
                   "author": "Amazon Linux", **extra}  # fmt: skip
        statement = _node(CC + "compliance_vex_statement", payload)
        locator = f"rpm:{stream.name}"
        create_edge(statement, stream, SCOPED, {"role": "product", "locator": locator})
        create_edge(statement, vuln or self.vuln, ASSESSES)
        return statement


def _row(finding: Entity) -> dict[str, Any]:
    rows = [r for r in reach_rows() if r["finding_id"] == str(finding.pk)]
    assert len(rows) == 1, rows
    return rows[0]


class TestJoin:
    @pytest.mark.spec("req-fedramp-20x-vdr-vex-1")
    def test_the_stream_comes_from_the_host_os_the_source_package_and_the_purl_repository(self) -> None:
        e = Estate()
        host = e.host(("amzn", "2023"))
        plain = e.finding(e.package(host, "curl"))
        assert _row(plain)["vex_stream"] == {"ecosystem": "rpm", "distro": "amzn2023", "repository": "core", "name": "curl"}
        sourced = e.finding(e.package(host, "openssh-clients", source="openssh"))
        assert _row(sourced)["vex_stream"]["name"] == "openssh"
        repo = e.finding(e.package(host, "kernel", purl="pkg:rpm/amazonlinux/kernel@5.10?arch=x86_64&repository_id=kernel-5.10"))
        assert _row(repo)["vex_stream"]["repository"] == "kernel-5.10"
        assert _row(plain)["vex_unjoined_reason"] is None

    @pytest.mark.spec("req-fedramp-20x-vdr-vex-4")
    @pytest.mark.spec("req-fedramp-20x-vdr-vex-8")
    def test_an_unjoined_row_says_why(self) -> None:
        e = Estate()
        unmapped = e.finding(e.package(e.host(("ubuntu", "24.04")), "curl"))
        bare = e.finding(e.package(e.host(), "curl"))
        two = e.finding(e.package(e.host(("amzn", "2"), ("amzn", "2023")), "curl"))
        same = e.finding(e.package(e.host(("amzn", "2023"), ("amzn", "2023")), "curl"))
        library = _node(C + "library", {"ecosystem": "pypi", "name": "lib", "version": "1"})
        lib_finding = e.finding(library)
        e.statement(e.stream("amzn2023", "curl"), "not_affected")
        assert _row(unmapped)["vex_unjoined_reason"] == "distro_not_mapped"
        assert _row(bare)["vex_unjoined_reason"] == "no_operating_system"
        assert _row(two)["vex_unjoined_reason"] == "distro_ambiguous"
        assert _row(two)["vex"] == [] and _row(two)["vex_stream"] is None
        assert _row(same)["vex_unjoined_reason"] is None and len(_row(same)["vex"]) == 1
        assert _row(lib_finding)["vex_unjoined_reason"] == "not_a_package"
        mixed = e.finding(e.package(e.host(("amzn", "2023"), ("ubuntu", "24.04")), "curl"))
        assert _row(mixed)["vex_unjoined_reason"] == "distro_ambiguous" and _row(mixed)["vex"] == []
        two_sources = e.package(e.host(("amzn", "2023")), "curl", source="curl")
        extra = _node(C + "source_package", {"ecosystem": "rpm", "distro": "amzn", "name": "libcurl", "version": "9"})
        create_edge(two_sources, extra, "DERIVES_FROM_SOURCE_PACKAGE__computing_core")
        split = e.finding(two_sources)
        assert _row(split)["vex_unjoined_reason"] == "source_ambiguous" and _row(split)["vex"] == []
        assert set(vex.UNJOINED_REASONS) >= {"not_a_package", "no_host", "no_operating_system", "distro_version_unknown",
                                             "distro_not_mapped", "distro_ambiguous", "source_ambiguous"}

    @pytest.mark.spec("req-fedramp-20x-vdr-vex-4")
    def test_a_host_whose_release_is_unknown_says_so(self) -> None:
        """George, Q245 c: computing_core's version unknown is its own reason, not no_operating_system or not mapped."""
        e = Estate()
        unknown = e.finding(e.package(e.host(("amzn", OPERATING_SYSTEM_VERSION_UNKNOWN)), "curl"))
        beside = e.finding(e.package(e.host(("amzn", OPERATING_SYSTEM_VERSION_UNKNOWN), ("amzn", "2023")), "curl"))
        e.statement(e.stream("amzn2023", "curl"), "not_affected")
        assert _row(unknown)["vex_unjoined_reason"] == "distro_version_unknown" and _row(unknown)["vex"] == []
        assert _row(beside)["vex_unjoined_reason"] == "distro_ambiguous"  # fail closed beside a known release

    @pytest.mark.spec("req-fedramp-20x-vdr-vex-8")
    def test_the_distro_table_is_the_only_mapping(self) -> None:
        assert vex.DISTRO_TOKENS == {("amzn", "2018.03"): "amzn1", ("amzn", "2"): "amzn2", ("amzn", "2023"): "amzn2023"}
        source = inspect.getsource(vex)
        for token in ("amzn1", "amzn2", "amzn2023"):
            # each token appears only inside the table (and its comments), never in the join's logic
            tree = ast.parse(source)
            literals = [n for n in ast.walk(tree) if isinstance(n, ast.Constant) and n.value == token]
            assert len(literals) == 1, token


class TestStatements:
    @pytest.mark.spec("req-fedramp-20x-vdr-vex-2")
    def test_current_statements_on_the_rows_vulnerability_only(self) -> None:
        e = Estate()
        finding = e.finding(e.package(e.host(("amzn", "2023")), "curl"))
        stream = e.stream("amzn2023", "curl")
        kept = e.statement(stream, "not_affected", justification="vulnerable_code_not_present")
        e.statement(stream, "affected", vuln=e.other_vuln)
        e.statement(stream, "fixed", state="withdrawn")
        e.statement(e.stream("amzn2", "curl"), "affected")
        (statement,) = _row(finding)["vex"]
        assert statement["statement_id"] == str(kept.pk)
        assert (statement["status"], statement["justification"], statement["author"]) == (
            "not_affected", "vulnerable_code_not_present", "Amazon Linux",
        )
        assert statement["locator"] == "rpm:" + stream.name

    @pytest.mark.spec("req-fedramp-20x-vdr-vex-3")
    def test_a_withdrawn_statement_drops_off_at_the_next_read(self) -> None:
        e = Estate()
        finding = e.finding(e.package(e.host(("amzn", "2023")), "curl"))
        statement = e.statement(e.stream("amzn2023", "curl"), "not_affected")
        before = _row(finding)
        assert len(before["vex"]) == 1
        made = patch_node(statement.pk, {"state": "withdrawn"})
        assert made.success, made.errors
        after = _row(finding)
        assert after["vex"] == []
        assert {k: v for k, v in after.items() if k != "vex"} == {k: v for k, v in before.items() if k != "vex"}

    @pytest.mark.spec("req-fedramp-20x-vdr-vex-9")
    def test_a_tombstoned_stream_or_edge_contributes_nothing(self) -> None:
        e = Estate()
        finding = e.finding(e.package(e.host(("amzn", "2023")), "curl"))
        stream = e.stream("amzn2023", "curl")
        e.statement(stream, "not_affected")
        assert len(_row(finding)["vex"]) == 1
        edge = Edge.objects.get(edge_type=SCOPED, to_entity_id=stream.pk)
        delete_node(edge.entity_id)
        assert _row(finding)["vex"] == []


class TestReadOnly:
    @pytest.mark.spec("req-fedramp-20x-vdr-vex-9")
    def test_the_join_writes_nothing(self) -> None:
        e = Estate()
        e.finding(e.package(e.host(("amzn", "2023")), "curl"))
        e.statement(e.stream("amzn2023", "curl"), "not_affected")
        before = (Entity.objects.count(), Edge.objects.count())
        reach_rows()
        assert (Entity.objects.count(), Edge.objects.count()) == before
        source = Path(vex.__file__).read_text()
        for writer in ("create_node", "create_edge", "submit_grift", "patch_node", "replace_node", ".save("):
            assert writer not in source


def _kept_exposures(e: Estate) -> dict[str, Entity]:
    """Keep the reach's exposures as the collector would: `{finding id: exposure}`."""
    from tap_plugin.fedramp_20x_vdr.exposures import EXPOSURE_KEY_FIELDS, exposure_rows
    from tap_plugin.fedramp_20x_vdr.tests.grid import EXPOSES, EXPOSURE, OPENED_AT, node

    out: dict[str, Entity] = {}
    for key, row in exposure_rows(reach_rows()).exposures.items():
        made = node(EXPOSURE, {**dict(zip(EXPOSURE_KEY_FIELDS, key, strict=True)), "status": "open", "opened_at": OPENED_AT})
        for finding_id in {r["finding_id"] for r in row.reach}:
            create_edge(made, Entity.objects.get(pk=finding_id), EXPOSES)
            out[finding_id] = made
    return out


class TestReport:
    @pytest.mark.spec("req-fedramp-20x-vdr-vex-5")
    def test_a_not_affected_statement_marks_and_cites_and_changes_no_key(self) -> None:
        from tap_plugin.fedramp_20x_vdr.exposures import exposure_rows

        e = Estate()
        e.finding(e.package(e.host(("amzn", "2023")), "curl"))
        before = set(exposure_rows(reach_rows()).exposures)
        e.statement(e.stream("amzn2023", "curl"), "not_affected", justification="vulnerable_code_not_present")
        assert set(exposure_rows(reach_rows()).exposures) == before

    @pytest.mark.spec("req-fedramp-20x-vdr-vex-5")
    @pytest.mark.spec("req-fedramp-20x-vdr-vex-6")
    @pytest.mark.spec("req-fedramp-20x-vdr-vex-7")
    def test_the_report_cites_every_status_and_its_disposition_is_unchanged(self) -> None:
        from datetime import UTC, datetime

        from tap_plugin.fedramp_20x_vdr.report.grid import exposure_facts
        from tap_plugin.fedramp_20x_vdr.report.records import Timeframes, detail, disposition

        e = Estate()
        finding = e.finding(e.package(e.host(("amzn", "2023")), "openssh-clients", source="openssh"))
        kept = _kept_exposures(e)
        now = datetime.now(UTC)
        tf = Timeframes(fedramp_class="b", evaluation_hours=168, acceptance_hours=4608, deadline_hours=lambda *_: None)
        (plain,) = exposure_facts("algo", now, db_alias="default")
        assert plain.vex == ()
        before = disposition(plain, now, tf)
        stream = e.stream("amzn2023", "openssh")
        for status, extra in (
            ("not_affected", {"justification": "vulnerable_code_not_present"}),
            ("fixed", {"action_statement": "ALAS2023-2026-0001"}),
            ("affected", {}),
            ("under_investigation", {}),
        ):
            e.statement(stream, status, **extra)
        # Read at an instant after the statements: one made after a report's generated_at is not in it (mapping-15).
        (cited,) = exposure_facts("algo", datetime.now(UTC), db_alias="default")
        assert {s["status"] for s in cited.vex} == {"not_affected", "fixed", "affected", "under_investigation"}
        assert disposition(cited, now, tf) == before
        assert cited.open and kept[str(finding.pk)]
        text = detail(cited, before, now, tf, "algo")["supplementaryRiskInformation"]
        assert "vendor statement: Amazon Linux says not_affected, vulnerable_code_not_present" in text
        assert "vendor statement: Amazon Linux says fixed (ALAS2023-2026-0001)" in text
        assert "vendor statement: Amazon Linux says affected" in text
        assert "vendor statement: Amazon Linux says under_investigation" in text
