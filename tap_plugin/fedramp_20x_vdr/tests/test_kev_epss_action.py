"""The KEV and EPSS exploitability action, run end to end on a grid (`req-fedramp-20x-vdr-kev-epss`).

Every value is invented (CVE-2099).
"""

from __future__ import annotations

import uuid
from decimal import Decimal
from types import SimpleNamespace
from typing import Any

import pytest
import tap_plugin.compliance_core.models as compliance  # noqa: F401 - trigger model registration
import tap_plugin.fedramp_20x_vdr.models as vdr
from tap_plugin.fedramp_20x_vdr.actions.kev_epss_exploitability.action import (
    KevEpssExploitabilityAction,
    decide,
)
from tap_plugin.fedramp_20x_vdr.analysis import UNANALYZED, Resolution, resolve_exploitability
from tap_plugin.fedramp_20x_vdr.tests.grid import exposure, finding, node

from tap_grid.models import Edge, Entity
from tap_grid.services import create_edge, patch_node

KEY = "fedramp_20x_vdr:kev_epss_exploitability"
VULN = "compliance_core__compliance_vulnerability"
EXPLOIT = "fedramp_20x_vdr__likely_exploitability"
REACH = "fedramp_20x_vdr__network_reachability"
SETTINGS = {"epss_irv": 0.20, "epss_non_irv": 0.55}
THRESHOLDS = {"epss_irv": Decimal("0.20"), "epss_non_irv": Decimal("0.55")}

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


@pytest.fixture(autouse=True)
def seeded() -> Any:
    from tap_auth.actors import BOOTLOADER, acting_as, get_builtin_actor
    from tap_cares.models import Action
    from tap_cares.registry import reconcile_action_nodes

    with acting_as(get_builtin_actor(BOOTLOADER)):
        reconcile_action_nodes()
    return Action.objects.get(action_registry=KEY)


def _configure(**over: Any) -> Any:
    from tap_cares.services import create_run_configuration

    return create_run_configuration(component=KEY, name=f"kev {uuid.uuid4().hex[:6]}", settings={**SETTINGS, **over})


def _run(action: Any, config: Any) -> Any:
    from tap_cares.services import run_action

    job = run_action(action, run_configuration=config, manual_run=True, manual_run_source="test")
    job.refresh_from_db()
    return job


def _exposed(key: str, cve: str, *, kev: bool | None, epss: float | None, **x: Any) -> Entity:
    f = finding(key, first_detected_at="2026-11-01T00:00:00+00:00")
    fields: dict[str, Any] = {"vuln_id": cve, "title": cve}
    if kev is not None:
        fields["kev"] = kev
    if epss is not None:
        fields["epss_score"] = epss
        fields["epss_date"] = "2026-12-01"
    create_edge(f, node(VULN, fields), "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core")
    return exposure(f, **x)


def _records() -> dict[str, Any]:
    """`{exposure id: record}` of every live kev_epss record."""
    out = {}
    for row in vdr.LikelyExploitability.objects.live().filter(analyzer="kev_epss"):
        [edge] = Edge.objects.live().filter(
            from_entity_id=row.entity_id, edge_type="ANALYZES_EXPOSURE__fedramp_20x_vdr"
        )
        out[str(edge.to_entity_id)] = row
    return out


def _v(kev: bool | None, epss: float | None, vuln_id: str = "CVE-2099-0001") -> Any:
    return SimpleNamespace(vuln_id=vuln_id, kev=kev, kev_added=None, epss_score=epss, epss_date=None)


class TestDecide:
    @pytest.mark.spec("req-fedramp-20x-vdr-kev-epss-2")
    def test_kev_or_epss(self) -> None:
        reachable, not_reachable = UNANALYZED, Resolution(False, "host", ("r",), ("person:alice",))
        assert decide([_v(True, 0.01)], not_reachable, THRESHOLDS)[0] is True
        assert decide([_v(False, 0.30)], reachable, THRESHOLDS)[0] is True
        assert decide([_v(False, 0.30)], not_reachable, THRESHOLDS)[0] is False
        assert decide([_v(False, 0.20)], reachable, THRESHOLDS)[0] is True  # at the threshold
        assert decide([_v(False, 0.55)], not_reachable, THRESHOLDS)[0] is True

    @pytest.mark.spec("req-fedramp-20x-vdr-kev-epss-2")
    def test_a_missing_reading_writes_no_record_unless_a_reading_says_likely(self) -> None:
        """Q202a: no record when a reading is missing and neither reading says likely."""
        assert decide([_v(None, 0.01)], UNANALYZED, THRESHOLDS)[0] is None
        assert decide([_v(False, None)], UNANALYZED, THRESHOLDS)[0] is None
        assert decide([], UNANALYZED, THRESHOLDS)[0] is None
        assert decide([_v(True, None)], UNANALYZED, THRESHOLDS)[0] is True
        assert decide([_v(None, 0.9)], UNANALYZED, THRESHOLDS)[0] is True

    @pytest.mark.spec("req-fedramp-20x-vdr-kev-epss-2")
    def test_several_vulnerabilities_combine_fail_safe(self) -> None:
        assert decide([_v(False, 0.01, "a"), _v(True, 0.01, "b")], UNANALYZED, THRESHOLDS)[0] is True
        assert decide([_v(False, 0.01, "a"), _v(False, 0.5, "b")], UNANALYZED, THRESHOLDS)[0] is True
        assert decide([_v(False, 0.01, "a"), _v(None, 0.01, "b")], UNANALYZED, THRESHOLDS)[0] is None
        assert decide([_v(False, 0.01, "a"), _v(False, 0.02, "b")], UNANALYZED, THRESHOLDS)[0] is False

    @pytest.mark.spec("req-fedramp-20x-vdr-kev-epss-3")
    def test_the_basis_states_the_inputs(self) -> None:
        reach = Resolution(False, "host", ("r1",), ("person:alice",))
        v = SimpleNamespace(vuln_id="CVE-2099-0002", kev=False, kev_added=None, epss_score=0.3,
                            epss_date=__import__("datetime").date(2026, 12, 1))  # fmt: skip
        value, basis = decide([v], reach, THRESHOLDS)
        assert value is False
        assert basis == {
            "kev": False, "kev_added": None, "epss_score": 0.3, "epss_date": "2026-12-01",
            "vulnerability_ids": ["CVE-2099-0002"],
            "reachability": {"value": False, "level": "host", "record_ids": ["r1"]},
            "threshold_name": "epss_non_irv", "threshold_applied": 0.55, "decided_by": "both_below",
        }  # fmt: skip


class TestConfiguration:
    @pytest.mark.spec("req-fedramp-20x-vdr-kev-epss-1")
    def test_registered_and_declared(self, seeded: Any) -> None:
        from tap_cares.actions import NO_SECRETS
        from tap_cares.registry import get_action

        cls = get_action(KEY)
        assert cls is KevEpssExploitabilityAction and seeded.action_registry == KEY
        assert cls.SECRETS is NO_SECRETS and cls.OVERLAP_WITHIN_CONFIGURATION is False
        assert sorted(cls.CONFIG_SCHEMA["required"]) == ["epss_irv", "epss_non_irv"]
        assert all("default" not in p for p in cls.CONFIG_SCHEMA["properties"].values())

    @pytest.mark.spec("req-fedramp-20x-vdr-kev-epss-1")
    @pytest.mark.parametrize(
        "bad", [{"epss_irv": None}, {"epss_non_irv": None}, {"epss_irv": 1.5}, {"epss_non_irv": -0.1}]
    )
    def test_a_configuration_missing_a_field_or_out_of_range_is_refused(self, bad: dict[str, Any]) -> None:
        from tap_cares.services import create_run_configuration

        settings = {**SETTINGS, **bad}
        settings = {k: v for k, v in settings.items() if v is not None}
        with pytest.raises(Exception) as caught:  # noqa: PT011 - core's refusal type is its own; the name is checked
            create_run_configuration(component=KEY, name="bad", settings=settings)
        assert next(iter(bad)) in str(caught.value)

    def test_self_test_writes_nothing(self, seeded: Any) -> None:
        _exposed("k1", "CVE-2099-0001", kev=True, epss=0.01)
        config = _configure()
        result = KevEpssExploitabilityAction.self_test(SimpleNamespace(settings=config.settings))
        assert result.status.value == "ready", result.summary
        assert not vdr.LikelyExploitability.objects.exists()


class TestRun:
    @pytest.mark.spec("req-fedramp-20x-vdr-kev-epss-2")
    @pytest.mark.spec("req-fedramp-20x-vdr-kev-epss-3")
    def test_a_run_writes_one_record_per_exposure_with_readings(self, seeded: Any) -> None:
        on_kev = _exposed("k1", "CVE-2099-0001", kev=True, epss=0.01)
        high = _exposed("k2", "CVE-2099-0002", kev=False, epss=0.30)
        low = _exposed("k3", "CVE-2099-0003", kev=False, epss=0.05)
        unread = _exposed("k4", "CVE-2099-0004", kev=None, epss=0.05)
        config = _configure()
        job = _run(seeded, config)
        assert (job.status, job.conclusion) == ("complete", "complete"), job.report
        got = _records()
        assert {x: r.likely_exploitable for x, r in got.items()} == {
            str(on_kev.pk): True, str(high.pk): True, str(low.pk): False,
        }  # fmt: skip
        assert str(unread.pk) not in got  # Q202a
        basis = got[str(high.pk)].analysis
        assert basis["epss_score"] == 0.30 and basis["threshold_name"] == "epss_irv"
        assert basis["run_configuration_id"] == str(config.entity_id)
        assert basis["reachability"] == {"value": None, "level": None, "record_ids": []}
        assert all(r.analyzer_key.startswith("vdr-exposure:") for r in got.values())

    @pytest.mark.spec("req-fedramp-20x-vdr-kev-epss-2")
    def test_resolved_reachability_chooses_the_threshold(self, seeded: Any) -> None:
        x = _exposed("k1", "CVE-2099-0001", kev=False, epss=0.30)
        person = node(REACH, {"analyzer": "person:alice", "analyzer_key": "r1", "reachable": False,
                              "analysis": {"basis": "no listener"}, "analyzed_at": "2026-11-01T00:00:00+00:00"})  # fmt: skip
        create_edge(person, x, "ANALYZES_EXPOSURE__fedramp_20x_vdr")
        _run(seeded, _configure())
        record = _records()[str(x.pk)]
        assert record.likely_exploitable is False
        assert record.analysis["threshold_name"] == "epss_non_irv"
        assert record.analysis["reachability"]["record_ids"] == [str(person.pk)]

    @pytest.mark.spec("req-fedramp-20x-vdr-kev-epss-5")
    def test_idempotent_lapse_aware_and_withdrawing(self, seeded: Any) -> None:
        stays = _exposed("k1", "CVE-2099-0001", kev=True, epss=0.01)
        closes = _exposed("k2", "CVE-2099-0002", kev=False, epss=0.05)
        reopens = _exposed("k3", "CVE-2099-0003", kev=False, epss=0.05)
        config = _configure()
        _run(seeded, config)
        first = {x: (r.entity_id, r.entity.version) for x, r in _records().items()}
        assert len(first) == 3

        job = _run(seeded, config)
        assert (
            job.report["counts"]["component"]["records_sent"] == 0
            and job.report["counts"]["component"]["records_withdrawn"] == 0
        )
        assert {x: (r.entity_id, r.entity.version) for x, r in _records().items()} == first

        assert patch_node(closes.pk, {"status": "closed"}).success
        assert patch_node(reopens.pk, {"opened_at": "2099-01-01T00:00:00+00:00"}).success  # reopened after the record
        job = _run(seeded, config)
        assert (
            job.report["counts"]["component"]["records_sent"] == 1
            and job.report["counts"]["component"]["records_withdrawn"] == 1
        )
        after = _records()
        assert str(closes.pk) not in after
        assert after[str(stays.pk)].entity.version == first[str(stays.pk)][1]
        assert after[str(reopens.pk)].entity_id == first[str(reopens.pk)][0]
        assert after[str(reopens.pk)].entity.version > first[str(reopens.pk)][1]

    @pytest.mark.spec("req-fedramp-20x-vdr-kev-epss-5")
    def test_a_reading_that_goes_missing_withdraws_the_record(self, seeded: Any) -> None:
        from tap_plugin.compliance_core.models import ComplianceVulnerability

        x = _exposed("k1", "CVE-2099-0001", kev=False, epss=0.05)
        config = _configure()
        _run(seeded, config)
        assert str(x.pk) in _records()
        vuln = ComplianceVulnerability.objects.get(vuln_id="CVE-2099-0001")
        assert patch_node(vuln.entity_id, {"epss_score": None}).success
        _run(seeded, config)
        assert str(x.pk) not in _records()

    @pytest.mark.spec("req-fedramp-20x-vdr-kev-epss-6")
    def test_another_analyzer_still_wins(self, seeded: Any) -> None:
        x = _exposed("k1", "CVE-2099-0001", kev=True, epss=0.9)
        person = node(EXPLOIT, {"analyzer": "person:alice", "analyzer_key": "e1", "likely_exploitable": False,
                                "analysis": {"basis": "patched in place"},
                                "analyzed_at": "2026-11-01T00:00:00+00:00"})  # fmt: skip
        create_edge(person, x, "ANALYZES_EXPOSURE__fedramp_20x_vdr")
        _run(seeded, _configure())
        assert _records()[str(x.pk)].likely_exploitable is True  # the action still writes its own
        got = resolve_exploitability([str(x.pk)])[str(x.pk)]
        assert (got.value, got.analyzers) == (False, ("person:alice",))


SUPERSEDED = "SUPERSEDED_BY_EXPOSURE__fedramp_20x_vdr"


def _replaced(key: str, cve: str) -> tuple[Entity, Entity]:
    """Two exposures of one open finding with KEV and EPSS readings: the one to be replaced, and its successor."""
    f = finding(key, first_detected_at="2026-11-01T00:00:00+00:00")
    vuln = node(VULN, {"vuln_id": cve, "title": cve, "kev": True, "epss_score": 0.01, "epss_date": "2026-12-01"})
    create_edge(f, vuln, "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core")
    return exposure(f), exposure(f, container_ref="successor")


class TestSuperseded:
    """Issue# 133 - fedramp-20x-vdr-tap: a replaced exposure keeps its record, so its completion can be read again."""

    @pytest.mark.spec("req-fedramp-20x-vdr-kev-epss-8")
    def test_a_superseded_exposure_keeps_its_record_and_a_plainly_closed_one_does_not(self, seeded: Any) -> None:
        old, new = _replaced("k1", "CVE-2099-0001")
        fixed = _exposed("k2", "CVE-2099-0002", kev=False, epss=0.05)
        config = _configure()
        _run(seeded, config)
        first = {x: (r.entity_id, r.entity.version, r.analyzed_at) for x, r in _records().items()}
        assert set(first) == {str(old.pk), str(new.pk), str(fixed.pk)}

        assert patch_node(old.pk, {"status": "closed"}).success
        create_edge(old, new, SUPERSEDED)
        assert patch_node(fixed.pk, {"status": "closed"}).success
        job = _run(seeded, config)
        counts = job.report["counts"]["component"]
        assert (counts["records_withdrawn"], counts["records_kept_superseded"], counts["records_sent"]) == (1, 1, 0)
        after = _records()
        assert str(fixed.pk) not in after
        kept = after[str(old.pk)]
        assert (kept.entity_id, kept.entity.version, kept.analyzed_at) == first[str(old.pk)]

        # A second run changes nothing, and still counts the record it keeps.
        counts = _run(seeded, config).report["counts"]["component"]
        assert (counts["records_withdrawn"], counts["records_kept_superseded"], counts["records_sent"]) == (0, 1, 0)

    @pytest.mark.spec("req-fedramp-20x-vdr-kev-epss-8")
    def test_a_mark_on_an_exposure_that_is_not_closed_keeps_nothing(self, seeded: Any) -> None:
        """The edge says superseded at the last close. An open exposure whose reading went missing is withdrawn."""
        from tap_plugin.compliance_core.models import ComplianceVulnerability

        old, new = _replaced("k1", "CVE-2099-0001")
        config = _configure()
        _run(seeded, config)
        create_edge(old, new, SUPERSEDED)  # a stale mark: the exposure is open
        vuln = ComplianceVulnerability.objects.get(vuln_id="CVE-2099-0001")
        assert patch_node(vuln.entity_id, {"kev": None}).success
        counts = _run(seeded, config).report["counts"]["component"]
        assert (counts["records_withdrawn"], counts["records_kept_superseded"]) == (2, 0)
        assert _records() == {}

    @pytest.mark.spec("req-fedramp-20x-vdr-kev-epss-8")
    def test_a_superseded_exposure_that_reopens_is_re_sent(self, seeded: Any) -> None:
        old, new = _replaced("k1", "CVE-2099-0001")
        config = _configure()
        _run(seeded, config)
        version = _records()[str(old.pk)].entity.version
        assert patch_node(old.pk, {"status": "closed"}).success
        create_edge(old, new, SUPERSEDED)
        _run(seeded, config)
        assert patch_node(old.pk, {"status": "open", "opened_at": "2099-01-01T00:00:00+00:00"}).success
        counts = _run(seeded, config).report["counts"]["component"]
        assert (counts["records_sent"], counts["records_kept_superseded"]) == (1, 0)
        assert _records()[str(old.pk)].entity.version > version

    @pytest.mark.spec("req-fedramp-20x-vdr-kev-epss-8")
    @pytest.mark.spec("req-fedramp-20x-vdr-supersession-6")
    def test_the_successor_reads_the_true_completion_not_the_evaluation_time(
        self, seeded: Any, method_registry: Any
    ) -> None:
        """The completion is the latest of the three times. Here the action's record is the latest, after `evaluated_at`."""
        from datetime import UTC, datetime

        from tap_plugin.fedramp_20x_vdr.report.grid import exposure_facts
        from tap_plugin.fedramp_20x_vdr.tests import grid as g

        method_registry.register_method(
            scheme="algo", evaluator="algo", collector=("tests", "algo"), documented_defaults=()
        )
        old, new = _replaced("k1", "CVE-2099-0001")
        g.on_one_host("vm-k1", old, new)  # a successor takes a completion only on its own runner (-supersession-11)
        backed = "2026-11-05T00:00:00+00:00"
        evaluated = g.evaluation(old, "algo", pain="N4", evaluator="algo", evaluated_at=backed)
        g.back_with_input(evaluated, "pain")
        g.reachability(old, False, analyzed_at=backed)
        config = _configure()
        _run(seeded, config)
        completed = _records()[str(old.pk)].analyzed_at
        assert completed > datetime.fromisoformat(backed)

        assert patch_node(old.pk, {"status": "closed"}).success
        create_edge(old, new, SUPERSEDED)
        _run(seeded, config)
        facts = exposure_facts("algo", datetime.now(UTC), db_alias="default")
        (found,) = [f for f in facts if f.open]
        assert found.predecessor_evaluated_at == completed
