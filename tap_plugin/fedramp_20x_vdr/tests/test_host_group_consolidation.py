"""Host group consolidation (`req-fedramp-20x-vdr-grouping`, FedRAMP VER-EVA-GRV; Issue# 140 - fedramp-20x-vdr-tap).

The pass itself is pure and tested on `ExposureFacts`; what the grid read and a run add is tested on a grid. Every
value is invented (CVE-2099).
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import tap_plugin.compliance_core.models as compliance  # noqa: F401 - trigger model registration
import tap_plugin.computing_core.models as computing  # noqa: F401 - trigger model registration
import tap_plugin.fedramp_20x_vdr.models as vdr
from tap_plugin.fedramp_20x_vdr.report import consolidate as c
from tap_plugin.fedramp_20x_vdr.report import records as r
from tap_plugin.fedramp_20x_vdr.report import schemas
from tap_plugin.fedramp_20x_vdr.tests.grid import (
    back_with_input,
    evaluation,
    exploitability,
    exposure,
    finding,
    node,
    reachability,
)

from tap_grid.grift import grift_import
from tap_grid.models import Edge, Entity
from tap_grid.services import create_edge, patch_node

NOW = datetime(2026, 12, 5, 12, tzinfo=UTC)
DAY1 = datetime(2026, 11, 1, tzinfo=UTC)
WEB = ("fleet", "web")
DB = ("fleet", "db")
CVE = (("CVE-2099-0010", "Widget overflow"),)


def _tf(hours: int | None = 24 * 400) -> r.Timeframes:
    return r.Timeframes(
        fedramp_class="b", evaluation_hours=7 * 24, acceptance_hours=192 * 24, deadline_hours=lambda p, col: hours
    )


def _member(n: int, **kw: Any) -> r.ExposureFacts:
    """One host-owned record of CVE-2099-0010 on package `widget`, rated N4 and analyzed, on a host of the web group."""
    key = {
        "finding_source": "grype", "finding_source_key": f"k{n}", "component_ref": "widget", "owner_kind": "host",
        "owner_ref": f"host-{n}", "container_ref": "",
    }  # fmt: skip
    key.update(kw.pop("key", {}))
    base: dict[str, Any] = {
        "key": key, "open": True, "detected_at": DAY1, "created_at": DAY1, "detection_source": "grype",
        "finding_name": f"finding {n}", "vulnerabilities": CVE, "evaluated": True, "pain": "N4",
        "likely_exploitable": False, "internet_reachable": False, "evaluated_at": DAY1 + timedelta(days=1),
        "pain_versions": ((DAY1 + timedelta(days=1), "N4"),), "cve_ids": ("CVE-2099-0010",), "host_groups": (WEB,),
    }  # fmt: skip
    base.update(kw)
    return r.ExposureFacts(**base)


def _docs(
    *facts: r.ExposureFacts, groups: Any = (WEB,), generated_at: datetime = NOW, limit: int | None = None
) -> r.Documents:
    periods = {"vdt": (NOW - timedelta(days=30), generated_at), "avi": (NOW - timedelta(days=30), generated_at)}
    return r.build_documents(
        facts, uri="https://example.com/cpo", periods=periods, generated_at=generated_at, tf=_tf(), scheme="algo",
        limit=limit, host_groups=groups,
    )  # fmt: skip


def _ids(rows: list[dict[str, Any]]) -> list[str]:
    return [row.get("vulnerabilityDetail", row)["providerTrackingId"] for row in rows]


def _exception(key: str, kind: str = "accepted-risk") -> r.ExceptionFacts:
    return r.ExceptionFacts(kind=kind, justification=None, description="ruled", in_force_since=DAY1, key=("t", key))


def _dump(docs: r.Documents) -> str:
    return json.dumps(docs.by_kind(), sort_keys=True, separators=(",", ":"))


class TestThePass:
    @pytest.mark.spec("req-fedramp-20x-vdr-grouping-1")
    def test_no_group_named_gives_the_documents_byte_for_byte(self) -> None:
        """Facts that would consolidate are written one per exposure when the configuration names no group."""
        members = [_member(n) for n in range(3)]
        plain = [r.ExposureFacts(**{**m.__dict__, "host_groups": ()}) for m in members]
        named_none = _docs(*members, groups=())
        assert _dump(named_none) == _dump(_docs(*plain, groups=()))
        assert len(named_none.vdt["vulnerabilities"]) == 3 and named_none.consolidation is None
        assert all(i.startswith("vdr-exposure:") for i in _ids(named_none.vdt["vulnerabilities"]))

    @pytest.mark.spec("req-fedramp-20x-vdr-grouping-1")
    def test_a_version_1_configuration_migrates_to_no_groups(self) -> None:
        from tap_plugin.fedramp_20x_vdr.actions.vdr_report.action import VdrReportAction

        from tap_cares.run_configuration import assert_config_schema, assert_migrates

        old = {"fedramp_id": "FR2099000001", "certification_package_overview_uri": "https://example.com/package",
               "fedramp_class": "b", "scheme": "algo", "reporting_start": "2026-01-01T00:00:00Z"}  # fmt: skip
        assert assert_config_schema(VdrReportAction).schema_version == 2
        assert_migrates(VdrReportAction, old, {**old, "consolidate_host_groups": []})

    @pytest.mark.spec("req-fedramp-20x-vdr-grouping-3")
    def test_three_hosts_of_one_group_are_one_record_and_a_host_outside_keeps_its_own(self) -> None:
        outside = _member(9, host_groups=())
        docs = _docs(_member(1), _member(2), _member(3), outside)
        ids = _ids(docs.vdt["vulnerabilities"])
        assert len(ids) == 2 and ids[0] == r.tracking_id(outside.key) and ids[1].startswith("vdr-group:")
        assert _ids(docs.mrh["activeVulnerabilities"]) == ids
        for kind, doc in docs.by_kind().items():
            assert schemas.validate(kind, doc) == [], kind

    @pytest.mark.spec("req-fedramp-20x-vdr-grouping-4")
    def test_fixed_members_and_open_members_are_two_records(self) -> None:
        fixed = [_member(n, open=False, closed_at=NOW - timedelta(days=n)) for n in (1, 2)]
        docs = _docs(*fixed, _member(3), _member(4))
        rows = docs.vdt["vulnerabilities"]
        assert len(rows) == 2 and len(set(_ids(rows))) == 2 and all(i.startswith("vdr-group:") for i in _ids(rows))
        assert sorted(row.get("finalDisposition", "active") for row in rows) == ["Remediated", "active"]

    @pytest.mark.spec("req-fedramp-20x-vdr-grouping-4")
    def test_an_exception_settles_only_the_members_it_covers(self) -> None:
        covered = _member(1, exceptions=(_exception("a"),))
        docs = _docs(covered, _member(2), _member(3))
        [accepted] = docs.avi["acceptedVulnerabilities"]
        assert accepted["vulnerabilityDetail"]["providerTrackingId"] == r.tracking_id(covered.key)  # a set of one
        [active] = docs.vdt["vulnerabilities"]
        assert active["providerTrackingId"].startswith("vdr-group:")

    @pytest.mark.spec("req-fedramp-20x-vdr-grouping-4")
    def test_members_accepted_by_different_exceptions_never_share_a_record_or_an_id(self) -> None:
        by_a = [_member(n, exceptions=(_exception("a"),)) for n in (1, 2)]
        by_b = [_member(n, exceptions=(_exception("b"),)) for n in (3, 4)]
        by_rule = [
            _member(n, detected_at=DAY1 - timedelta(days=400), evaluated_at=DAY1 - timedelta(days=399)) for n in (5, 6)
        ]
        docs = _docs(*by_a, *by_b, *by_rule)
        ids = _ids(docs.avi["acceptedVulnerabilities"])
        assert len(ids) == len(set(ids)) == 3 and all(i.startswith("vdr-group:") for i in ids)
        rationales = sorted(row["acceptanceRationale"] for row in docs.avi["acceptedVulnerabilities"])
        assert rationales[0].startswith("Not fully mitigated") and rationales[1:] == ["accepted-risk: ruled"] * 2
        for doc in docs.by_kind().values():
            for name in ("vulnerabilities", "activeVulnerabilities", "acceptedVulnerabilities"):
                assert len(_ids(doc.get(name, []))) == len(set(_ids(doc.get(name, []))))

    @pytest.mark.spec("req-fedramp-20x-vdr-grouping-4")
    def test_a_period_document_shows_the_members_that_closed_inside_it_under_the_same_id(self) -> None:
        """Two fixed in the period and one fixed before it: one id, in the period from two members, in history from three."""
        early = _member(1, open=False, closed_at=NOW - timedelta(days=60), detected_at=DAY1 - timedelta(days=200))
        inside = [_member(n, open=False, closed_at=NOW - timedelta(days=n)) for n in (2, 3)]
        docs = _docs(early, *inside)
        [period] = docs.vdt["vulnerabilities"]
        [history] = docs.mrh["activeVulnerabilities"]
        assert period["providerTrackingId"] == history["providerTrackingId"]
        assert period["detection"]["detectedAt"] == r.instant(DAY1)
        assert history["detection"]["detectedAt"] == r.instant(DAY1 - timedelta(days=200))
        only_early = _docs(early, _member(4, open=False, closed_at=NOW - timedelta(days=90)))
        assert only_early.vdt["vulnerabilities"] == [] and len(only_early.mrh["activeVulnerabilities"]) == 1

    @pytest.mark.spec("req-fedramp-20x-vdr-grouping-5")
    def test_a_program_owner_and_a_host_owner_are_one_record(self) -> None:
        by_program = _member(2, key={"owner_kind": "program", "owner_ref": "program-2"})
        [record] = _docs(_member(1), by_program).vdt["vulnerabilities"]
        assert record["providerTrackingId"].startswith("vdr-group:")

    @pytest.mark.spec("req-fedramp-20x-vdr-grouping-6")
    def test_a_record_that_is_no_candidate_is_exactly_what_it_was(self) -> None:
        in_two = _member(7, host_groups=(DB, WEB))
        in_none = _member(8, host_groups=())
        no_vulnerability = [_member(n, vulnerabilities=(), cve_ids=()) for n in (5, 6)]
        alone = _docs(in_two, in_none, *no_vulnerability, groups=())
        docs = _docs(_member(1), _member(2), in_two, in_none, *no_vulnerability, groups=(DB, WEB))
        kept = [row for row in docs.vdt["vulnerabilities"] if row["providerTrackingId"].startswith("vdr-exposure:")]
        assert kept == alone.vdt["vulnerabilities"] and len(kept) == 4
        assert docs.consolidation.several == 1
        assert docs.consolidation.groups == {DB: (0, 0), WEB: (2, 1)}

    @pytest.mark.spec("req-fedramp-20x-vdr-grouping-6")
    def test_a_different_component_source_or_vulnerability_is_another_record(self) -> None:
        docs = _docs(
            _member(1), _member(2, key={"component_ref": "gadget"}), _member(3, key={"finding_source": "trivy"}),
            _member(4, vulnerabilities=(("CVE-2099-0011", "Other"),)), _member(5, host_groups=(DB,)), groups=(DB, WEB),
        )  # fmt: skip
        assert len(docs.vdt["vulnerabilities"]) == 5 and docs.consolidation.groups == {DB: (0, 0), WEB: (0, 0)}

    @pytest.mark.spec("req-fedramp-20x-vdr-grouping-7")
    def test_worst_member_and_earliest_clock(self) -> None:
        first = _member(1, pain="N3", pain_versions=((DAY1 + timedelta(days=1), "N3"),), internet_reachable=True)
        second = _member(
            2, detected_at=DAY1 + timedelta(days=7), created_at=DAY1 + timedelta(days=7),
            evaluated_at=DAY1 + timedelta(days=8), pain_versions=((DAY1 + timedelta(days=8), "N4"),),
        )  # fmt: skip
        [record] = _docs(first, second).vdt["vulnerabilities"]
        assert record["detection"]["detectedAt"] == r.instant(DAY1)
        assert record["currentRating"] == 4 and record["potentialAgencyImpact"] == "N4 under scheme algo"
        assert record["isInternetReachable"] is True and record["isLikelyExploitable"] is False
        assert record["evaluationCompletedAt"] == r.instant(DAY1 + timedelta(days=1))

    @pytest.mark.spec("req-fedramp-20x-vdr-grouping-7")
    def test_one_overdue_member_makes_the_record_overdue_with_its_explanation(self) -> None:
        def docs_at(hours: int) -> dict[str, Any]:
            late = _member(2, detected_at=DAY1 + timedelta(days=20), evaluated_at=DAY1 + timedelta(days=21))
            periods = {"vdt": (NOW - timedelta(days=30), NOW), "avi": (NOW - timedelta(days=30), NOW)}
            tf = r.Timeframes("b", 7 * 24, 192 * 24, lambda p, col: hours)
            built = r.build_documents(
                [_member(1), late], uri="https://example.com/cpo", periods=periods, generated_at=NOW, tf=tf,
                scheme="algo", host_groups=(WEB,),
            )  # fmt: skip
            [record] = built.vdt["vulnerabilities"]
            return dict(record["overdueStatus"])

        # 20 days from evaluation: the member evaluated on day 2 is past it on 5 December, the one on day 22 is not.
        assert docs_at(20 * 24)["isOverdue"] is True and "Past 480 hours" in docs_at(20 * 24)["explanation"]
        # Neither is overdue: the earliest deadline is the one shown.
        due = (DAY1 + timedelta(days=1, hours=24 * 60)).date().isoformat()
        assert docs_at(60 * 24) == {"isOverdue": False, "explanation": f"Due {due} (class b, N4, nlev; VDR-TFR-PVR)"}

    @pytest.mark.spec("req-fedramp-20x-vdr-grouping-7")
    def test_a_rating_or_an_analysis_is_never_hidden_by_a_member_without_one(self) -> None:
        rated = [_member(n, pain="N5", pain_versions=((DAY1, "N5"),)) for n in (1, 2)]
        unrated = [_member(n, pain=None, pain_versions=(), evaluated_at=None) for n in (3, 4)]
        rows = _docs(*rated, *unrated).vdt["vulnerabilities"]
        assert len(rows) == len(set(_ids(rows))) == 2
        assert sorted(row.get("currentRating") or 0 for row in rows) == [0, 5]
        analyzed = [_member(n) for n in (1, 2)]
        not_reached = [_member(n, internet_reachable=None, evaluated_at=None) for n in (3, 4)]
        not_exploit = [_member(n, likely_exploitable=None, evaluated_at=None) for n in (5, 6)]
        rows = _docs(*analyzed, *not_reached, *not_exploit).vdt["vulnerabilities"]
        assert len(rows) == len(set(_ids(rows))) == 3
        assert sorted("isInternetReachable" in row for row in rows) == [False, True, True]
        assert sorted("isLikelyExploitable" in row for row in rows) == [False, True, True]
        # A rated N5 member and an unrated one, one of each: two records, each its own.
        rows = _docs(rated[0], unrated[0]).vdt["vulnerabilities"]
        assert len(rows) == 2 and all(i.startswith("vdr-exposure:") for i in _ids(rows))

    @pytest.mark.spec("req-fedramp-20x-vdr-grouping-7")
    def test_reduction_events_are_each_time_the_highest_member_rating_fell(self) -> None:
        a = _member(1, pain="N2", pain_versions=((DAY1, "N4"), (DAY1 + timedelta(days=10), "N2")))
        b = _member(2, pain="N3", pain_versions=((DAY1 + timedelta(days=2), "N3"),))
        [record] = _docs(a, b).vdt["vulnerabilities"]
        # 4 alone, then 4 and 3, then 2 and 3: the highest fell once, to 3, when the first member went to N2.
        assert record["painReductionEvents"] == [{"reducedAt": r.instant(DAY1 + timedelta(days=10)), "rating": 3}]
        assert record["currentRating"] == 3
        never = c.group_reductions([_member(3, pain=None, pain_versions=())])
        assert never is None

    @pytest.mark.spec("req-fedramp-20x-vdr-grouping-8")
    def test_nothing_is_added_and_the_id_names_no_host(self) -> None:
        alone = _docs(_member(1), groups=()).vdt["vulnerabilities"][0]
        docs = _docs(_member(1), _member(2), _member(3))
        [record] = docs.vdt["vulnerabilities"]
        assert set(record) == set(alone)
        assert record["supplementaryRiskInformation"] == alone["supplementaryRiskInformation"]
        text = _dump(docs)
        assert not any(word in text for word in ("fleet", "web", "host-", "member", 'group"'))
        # The same id on the next run, and when a member host is replaced by another host of the group.
        replaced = _docs(
            _member(1), _member(2), _member(4, key={"owner_ref": "host-new"}), generated_at=NOW + timedelta(days=1)
        )
        assert _ids(replaced.vdt["vulnerabilities"]) == [record["providerTrackingId"]]
        for kind, doc in docs.by_kind().items():
            assert schemas.validate(kind, doc) == [], kind

    @pytest.mark.spec("req-fedramp-20x-vdr-grouping-8")
    def test_each_item_of_supplementary_text_appears_once_and_an_absence_of_any_member_is_said(self) -> None:
        with_time = _member(1)
        without = _member(2, detected_at=None)
        [record] = _docs(with_time, without).vdt["vulnerabilities"]
        assert record["supplementaryRiskInformation"] == "CVE CVE-2099-0010; The source gave no detection time"

    @pytest.mark.spec("req-fedramp-20x-vdr-grouping-10")
    def test_the_summary_counts_each_named_group(self) -> None:
        web = [_member(n) for n in (1, 2, 3)] + [_member(n, key={"component_ref": "gadget"}) for n in (4, 5)]
        docs = _docs(*web, _member(6, host_groups=(DB,)), groups=(DB, WEB))
        assert docs.consolidation.groups == {DB: (0, 0), WEB: (5, 2)} and docs.consolidation.several == 0

    @pytest.mark.spec("req-fedramp-20x-vdr-report-action-7")
    def test_the_self_test_cap_applies_after_consolidation(self) -> None:
        docs = _docs(_member(1), _member(2), _member(9, host_groups=()), limit=1)
        assert len(docs.vdt["vulnerabilities"]) == 1 and len(docs.mrh["activeVulnerabilities"]) == 1


# -- on a grid --------------------------------------------------------------------------------------------------------

KEY = "fedramp_20x_vdr:vdr_report"
PACKAGE = Path(vdr.__file__).resolve().parents[1]
C = "computing_core__"
VULN = "compliance_core__compliance_vulnerability"
CONCERNS = "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core"
MEMBER = "MEMBER_OF_HOST_GROUP__computing_core"
SETTINGS = {
    "fedramp_id": "FR2099000001",
    "certification_package_overview_uri": "https://example.com/package",
    "fedramp_class": "b",
    "scheme": "algo",
    "reporting_start": "2026-01-01T00:00:00Z",
}
EVALUATED = {"evaluator": "algo", "evaluated_at": "2026-11-29T09:00:00+00:00"}
GROUP_TYPE = "assert-fleet"

on_grid = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


@pytest.fixture
def action(tmp_path: Path, settings: Any, method_registry: Any) -> Any:
    """The timeframe rows, a file store, the action's node, and a registered method for the scheme `algo`."""
    from tap_auth.actors import BOOTLOADER, acting_as, get_builtin_actor
    from tap_cares.models import Action
    from tap_cares.registry import reconcile_action_nodes
    from tap_files.store.local import LocalBackend

    result = grift_import(json.loads((PACKAGE / "grift" / "timeframes.grift.json").read_text(encoding="utf-8")))
    assert result.success, [e.message for e in result.errors]
    root = tmp_path / "files"
    root.mkdir()
    LocalBackend(root).initialise()
    settings.TAP_FILES_ROOT = str(root)
    method_registry.register_method(
        scheme="algo", evaluator="algo", collector=("tests", "algo"), documented_defaults=()
    )
    with acting_as(get_builtin_actor(BOOTLOADER)):
        reconcile_action_nodes()
    return Action.objects.get(action_registry=KEY)


def _configure(*groups: str, **over: Any) -> Any:
    from tap_cares.services import create_run_configuration

    named = [{"host_group_type": GROUP_TYPE, "stable_id": g} for g in groups]
    return create_run_configuration(
        component=KEY,
        name=f"vdr {uuid.uuid4().hex[:6]}",
        settings={**SETTINGS, "consolidate_host_groups": named, **over},
    )


def _run(action: Any, config: Any, **kw: Any) -> Any:
    from tap_cares.services import run_action

    job = run_action(action, run_configuration=config, manual_run=True, manual_run_source="test", **kw)
    job.refresh_from_db()
    return job


def _bodies(job: Any) -> dict[str, dict[str, Any]]:
    from tap_files.holding import identifier_for
    from tap_files.services import _backend

    out: dict[str, dict[str, Any]] = {}
    for report in vdr.Fedramp20xVdrReport.objects.filter(tap_run_id=job.entity_id):
        [edge] = Edge.objects.filter(edge_type="FILE_CONTENTS", to_entity_id=report.entity_id)
        opened = _backend.backend().open(identifier_for(edge.from_entity_id), None)
        try:
            out[report.kind] = json.loads(opened.stream.read())
        finally:
            opened.close()
    return out


def _summary(job: Any) -> str:
    from tap_plugin.fedramp_20x_vdr.tests._report import summary_of

    return str(summary_of(job))


def _host(stable_id: str) -> Entity:
    return node(
        C + "host",
        {"stable_id": stable_id, "kind": "virtual_machine"},
        dimensions={"tap.computing.host_type": "assert"},
    )


def _group(stable_id: str, *hosts: Entity) -> Entity:
    made = node(
        C + "host_group",
        {"stable_id": stable_id, "name": stable_id},
        dimensions={"tap.computing.host_group_type": GROUP_TYPE},
    )
    for host in hosts:
        create_edge(host, made, MEMBER)
    return made


def _cve(cve: str) -> Entity:
    from tap_plugin.compliance_core.models import ComplianceVulnerability

    row = ComplianceVulnerability.objects.filter(vuln_id=cve).first()
    return row.entity if row is not None else node(VULN, {"vuln_id": cve, "title": f"{cve} in widget"})


def _exposed(
    key: str, cve: str = "CVE-2099-0010", *, component: str = "widget", **exposure_key: str
) -> tuple[Entity, Entity]:
    """A rated, analyzed exposure of `cve` on package `component`; the caller draws its owner edge."""
    f = finding(key, first_detected_at="2026-11-01T00:00:00+00:00")
    create_edge(f, _cve(cve), CONCERNS)
    x = exposure(f, component_ref=component, **exposure_key)
    back_with_input(evaluation(x, "algo", pain="N4", **EVALUATED), "pain")
    reachability(x, True)
    exploitability(x, True)
    return f, x


def _on_host(key: str, host: Entity, cve: str = "CVE-2099-0010", **kw: Any) -> tuple[Entity, Entity]:
    f, x = _exposed(key, cve, owner_kind="host", owner_ref=f"host:{key}", **kw)
    create_edge(x, host, "OWNED_BY_HOST__fedramp_20x_vdr")
    return f, x


def _records(job: Any, kind: str = "vdt", array: str = "vulnerabilities") -> list[dict[str, Any]]:
    assert (job.status, job.conclusion) == ("complete", "complete"), job.report
    return list(_bodies(job)[kind][array])


@on_grid
@pytest.mark.spec("req-fedramp-20x-vdr-grouping-1")
def test_a_stored_version_1_configuration_runs_unchanged_and_is_migrated(action: Any) -> None:
    """The gate of the build: a configuration saved before this requirement keeps producing what it produced."""
    from tap_cares.models import RunConfiguration

    hosts = [_host(f"vm-{n}") for n in range(3)]
    _group("web", *hosts)
    for n, host in enumerate(hosts):
        _on_host(f"k{n}", host)
    current = _records(_run(action, _configure()))
    stored = _configure()
    RunConfiguration.objects.filter(entity_id=stored.entity_id).update(settings=dict(SETTINGS), schema_version=1)  # type: ignore[misc]
    job = _run(action, stored)
    assert _records(job) == current and len(current) == 3
    assert all(row["providerTrackingId"].startswith("vdr-exposure:") for row in current)
    assert "consolidated" not in _summary(job)
    row = RunConfiguration.objects.get(entity_id=stored.entity_id)
    assert row.schema_version == 2 and row.settings == {**SETTINGS, "consolidate_host_groups": []}


@on_grid
@pytest.mark.spec("req-fedramp-20x-vdr-grouping-1")
def test_a_configuration_without_the_field_is_refused(action: Any) -> None:
    from tap_cares.services import create_run_configuration

    with pytest.raises(Exception, match="consolidate_host_groups"):
        create_run_configuration(component=KEY, name="no field", settings=dict(SETTINGS))
    from tap_plugin.fedramp_20x_vdr.actions.vdr_report.action import ReportRunError, _settings

    with pytest.raises(ReportRunError, match="consolidate_host_groups"):
        _settings(dict(SETTINGS))


@on_grid
@pytest.mark.spec("req-fedramp-20x-vdr-grouping-3")
@pytest.mark.spec("req-fedramp-20x-vdr-grouping-10")
def test_a_run_writes_one_record_for_three_hosts_of_a_named_group(action: Any) -> None:
    hosts = [_host(f"vm-{n}") for n in range(4)]
    _group("web", *hosts[:3])
    for n, host in enumerate(hosts):
        _on_host(f"k{n}", host)
    job = _run(action, _configure("web"))
    rows = _records(job)
    assert sorted(row["providerTrackingId"].split(":")[0] for row in rows) == ["vdr-exposure", "vdr-group"]
    assert len(_records(job, "mrh", "activeVulnerabilities")) == 2
    assert vdr.Fedramp20xVdrReport.objects.get(tap_run_id=job.entity_id, kind="vdt").record_count == 2
    assert "consolidated by host group: assert-fleet/web 3 record(s) into 1" in _summary(job)


@on_grid
@pytest.mark.spec("req-fedramp-20x-vdr-grouping-2")
def test_a_run_with_a_group_named_changes_nothing_upstream(action: Any) -> None:
    from tap_plugin.fedramp_20x_vdr.exposures import open_exposure_rows

    hosts = [_host(f"vm-{n}") for n in range(3)]
    _group("web", *hosts)
    for n, host in enumerate(hosts):
        _on_host(f"k{n}", host)
    made_by_a_run = {"fedramp_20x_vdr__vdr_report", "fedramp_20x_vdr__vdr_report_chain"}

    def upstream() -> tuple[Any, Any, Any]:
        nodes = {
            (e.entity_type, str(e.pk), e.version)
            for e in Entity.objects.filter(entity_type__regex=r"^(fedramp_20x_vdr|compliance_core|computing_core)__")
            if e.entity_type not in made_by_a_run
        }
        edges = {
            (e.edge_type, str(e.from_entity_id), str(e.to_entity_id))
            for e in Edge.objects.exclude(edge_type__in=["FILE_CONTENTS", "HEADS_VDR_REPORT__fedramp_20x_vdr"])
            if "__" in e.edge_type
            and e.edge_type.split("__")[-1] in ("fedramp_20x_vdr", "compliance_core", "computing_core")
        }
        return nodes, edges, json.dumps(open_exposure_rows("default"), sort_keys=True, default=str)

    before = upstream()
    assert len(_records(_run(action, _configure("web")))) == 1
    assert upstream() == before


@on_grid
@pytest.mark.spec("req-fedramp-20x-vdr-grouping-4")
def test_a_run_groups_the_fixed_members_apart_from_the_open_one(action: Any) -> None:
    hosts = [_host(f"vm-{n}") for n in range(3)]
    _group("web", *hosts)
    made = [_on_host(f"k{n}", host) for n, host in enumerate(hosts)]
    for f, _x in made[:2]:
        assert patch_node(f.pk, {"status": "resolved"}).success
    rows = _records(_run(action, _configure("web")))
    assert len(rows) == 2 and len({row["providerTrackingId"] for row in rows}) == 2
    [fixed] = [row for row in rows if row.get("finalDisposition") == "Remediated"]
    assert fixed["providerTrackingId"].startswith("vdr-group:")


@on_grid
@pytest.mark.spec("req-fedramp-20x-vdr-grouping-5")
def test_a_program_on_one_host_and_a_host_owner_on_another_are_one_record(action: Any) -> None:
    from tap_plugin.computing_core.references import runner_ref

    first, second = _host("vm-a"), _host("vm-b")
    _group("web", first, second)
    _on_host("k-host", first)
    runs_on = runner_ref(C + "host", {"dimension:tap.computing.host_type": "assert", "stable_id": "vm-b"})
    program = node(
        C + "program", {"program_name": "widgetd", "runs_on": runs_on, "path": "/usr/bin/widgetd", "entry": ""}
    )
    create_edge(second, program, "RUNS_PROGRAM__computing_core")
    _f, x = _exposed("k-program", owner_kind="program", owner_ref="program:widgetd")
    create_edge(x, program, "OWNED_BY_PROGRAM__fedramp_20x_vdr")
    [record] = _records(_run(action, _configure("web")))
    assert record["providerTrackingId"].startswith("vdr-group:")


@on_grid
@pytest.mark.spec("req-fedramp-20x-vdr-grouping-6")
def test_a_container_two_groups_no_group_and_no_owner_are_left_alone(action: Any) -> None:
    grouped, in_two, outside, with_container = _host("vm-a"), _host("vm-b"), _host("vm-c"), _host("vm-d")
    _group("web", grouped, in_two, with_container)
    _group("db", in_two)
    _on_host("k-a1", grouped)
    _on_host("k-a2", grouped)  # a second finding of the same vulnerability on the same host: it consolidates
    _on_host("k-two", in_two)
    _on_host("k-out", outside)
    _f, contained = _exposed(
        "k-container", owner_kind="host", owner_ref="host:k-container", container_ref="container:c1"
    )
    create_edge(contained, with_container, "OWNED_BY_HOST__fedramp_20x_vdr")
    _exposed("k-none")
    plain = _records(_run(action, _configure(fedramp_id="FR2099000002")))
    job = _run(action, _configure("web", "db"))
    rows = _records(job)
    kept = [row for row in rows if row["providerTrackingId"].startswith("vdr-exposure:")]
    assert len(plain) == 6 and len(rows) == 5 and len(kept) == 4
    assert all(row in plain for row in kept)
    summary = _summary(job)
    assert "assert-fleet/db 0 record(s) into 0, assert-fleet/web 2 record(s) into 1" in summary
    assert "1 record(s) left per host (host in several named groups)" in summary


@on_grid
@pytest.mark.spec("req-fedramp-20x-vdr-grouping-9")
def test_only_a_named_group_consolidates_and_two_configurations_differ(action: Any) -> None:
    web, db = [_host(f"web-{n}") for n in range(2)], [_host(f"db-{n}") for n in range(2)]
    _group("web", *web)
    _group("db", *db)
    for n, host in enumerate([*web, *db]):
        _on_host(f"k{n}", host)
    assert len(_records(_run(action, _configure()))) == 4  # groups on the grid that no configuration names
    by_web = _records(_run(action, _configure("web", fedramp_id="FR2099000002")))
    by_db = _records(_run(action, _configure("db", fedramp_id="FR2099000003")))
    assert len(by_web) == len(by_db) == 3
    assert {row["providerTrackingId"] for row in by_web} != {row["providerTrackingId"] for row in by_db}


@on_grid
@pytest.mark.spec("req-fedramp-20x-vdr-grouping-9")
def test_a_named_group_the_grid_does_not_hold_fails_the_run_and_the_self_test(action: Any) -> None:
    from tap_files.models import TapFile

    _on_host("k1", _host("vm-a"))
    config = _configure("nowhere")
    checked = _run(action, config, self_test_only=True)
    assert checked.self_test["status"] != "ready" and "assert-fleet/nowhere" in checked.self_test["summary"]
    job = _run(action, config)
    assert job.status == "failed" and "assert-fleet/nowhere" in json.dumps(job.report, default=str)
    assert not vdr.Fedramp20xVdrReport.objects.exists() and not TapFile.objects.exists()


@on_grid
@pytest.mark.spec("req-fedramp-20x-vdr-grouping-9")
def test_a_membership_made_after_the_report_instant_is_not_in_that_report(action: Any) -> None:
    from tap_plugin.fedramp_20x_vdr.report.grid import exposure_facts, named_host_groups

    hosts = [_host(f"vm-{n}") for n in range(2)]
    group = _group("web", hosts[0])
    for n, host in enumerate(hosts):
        _on_host(f"k{n}", host)
    named = named_host_groups([(GROUP_TYPE, "web")], db_alias="default")
    assert named == {str(group.pk): (GROUP_TYPE, "web")}
    before = datetime.now(UTC)
    create_edge(hosts[1], group, MEMBER)
    then = exposure_facts("algo", before, db_alias="default", host_groups=named)
    now = exposure_facts("algo", datetime.now(UTC) + timedelta(seconds=1), db_alias="default", host_groups=named)
    assert sorted(len(f.host_groups) for f in then) == [0, 1] and [len(f.host_groups) for f in now] == [1, 1]
    assert all(
        f.host_groups == ()
        for f in exposure_facts("algo", datetime.now(UTC) + timedelta(seconds=1), db_alias="default")
    )
