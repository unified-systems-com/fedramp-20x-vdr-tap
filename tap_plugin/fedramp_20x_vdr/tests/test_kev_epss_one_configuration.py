"""One kev_epss_exploitability configuration per grid (`req-fedramp-20x-vdr-kev-epss-7`, George Q217b, 2026-12-17)."""

from __future__ import annotations

import uuid
from types import SimpleNamespace
from typing import Any

import pytest
import tap_plugin.compliance_core.models as compliance  # noqa: F401 - trigger model registration
import tap_plugin.fedramp_20x_vdr.models as vdr
from tap_plugin.fedramp_20x_vdr.actions.kev_epss_exploitability.action import KevEpssExploitabilityAction
from tap_plugin.fedramp_20x_vdr.tests.grid import exposure, finding, node

from tap_grid.services import create_edge

KEY = "fedramp_20x_vdr:kev_epss_exploitability"
SETTINGS = {"epss_irv": 0.20, "epss_non_irv": 0.55}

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


@pytest.mark.spec("req-fedramp-20x-vdr-kev-epss-7")
def test_a_second_configuration_never_runs_and_names_the_first(seeded: Any) -> None:
    f = finding("k1", first_detected_at="2026-11-01T00:00:00+00:00")
    create_edge(f, node("compliance_core__compliance_vulnerability", {"vuln_id": "CVE-2099-0001", "title": "t",
                                                                      "kev": True, "epss_score": 0.9}),
                "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core")  # fmt: skip
    exposure(f)
    first = _configure()
    second = _configure(epss_irv=0.9, epss_non_irv=0.95)

    refused = _run(seeded, second)
    assert refused.status != "complete" or refused.conclusion != "complete"
    assert str(first.entity_id) in str(refused.report)
    assert not vdr.LikelyExploitability.objects.exists()  # refused before any write

    result = KevEpssExploitabilityAction.self_test(
        SimpleNamespace(settings=second.settings, run_configuration_entity_id=second.entity_id)
    )
    assert result.status.value != "ready" and str(first.entity_id) in result.summary

    job = _run(seeded, first)
    assert (job.status, job.conclusion) == ("complete", "complete"), job.report
    assert vdr.LikelyExploitability.objects.filter(analyzer="kev_epss").count() == 1


@pytest.mark.spec("req-fedramp-20x-vdr-kev-epss-7")
def test_the_only_configuration_runs_after_the_first_is_deleted(seeded: Any) -> None:
    from tap_cares.services import delete_run_configuration

    first = _configure()
    second = _configure()
    delete_run_configuration(first.entity_id)
    job = _run(seeded, second)
    assert (job.status, job.conclusion) == ("complete", "complete"), job.report
