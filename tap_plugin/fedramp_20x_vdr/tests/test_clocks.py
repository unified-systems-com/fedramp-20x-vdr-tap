"""The deadline and incident Searches (`req-fedramp-20x-vdr-deadlines`, `-incidents`, `-effective-4/6/8`, `-method-5`)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import tap_plugin.compliance_core.models as compliance  # noqa: F401 - trigger model registration
import tap_plugin.fedramp_20x_vdr.models as vdr  # noqa: F401 - trigger model registration
from tap_plugin.fedramp_20x_vdr import deadlines
from tap_plugin.fedramp_20x_vdr.searches import clocks
from tap_plugin.fedramp_20x_vdr.tests.grid import back_with_input, evaluation, exploitability, exposure, reachability

from tap_grid.grift import grift_import
from tap_grid.models import Entity, Search
from tap_grid.search import execute_search
from tap_grid.services import create_node

PACKAGE = Path(clocks.__file__).parents[1]
EVALUATION = "fedramp_20x_vdr__vdr_evaluation"
FINDING = "compliance_core__compliance_finding"
NOW = datetime(2026, 10, 21, 12, 0, tzinfo=UTC)
WHO = {"evaluator": "a.reviewer", "evaluated_at": "2026-10-20T09:00:00+00:00"}
#: The scheme every test reads unless it names another; any name serves, and none is a default (Q198).
SCHEME = "algo"

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


@pytest.fixture(autouse=True)
def seeded() -> None:
    assert grift_import(json.loads((PACKAGE / "grift" / "timeframes.grift.json").read_text(encoding="utf-8"))).success


def _node(type_slug: str, payload: dict[str, Any]) -> Entity:
    made = create_node(type_slug, payload)
    assert made.success, made.errors
    return Entity.objects.get(pk=made.entity_id)


def make(
    key: str,
    *,
    ago: timedelta | None = timedelta(hours=1),
    exposure_status: str = "open",
    scheme: str | None = SCHEME,
    reachable: bool | None = None,
    exploitable: bool | None = None,
    inputs: tuple[str, ...] = (),
    **fields: Any,
) -> Entity:
    """A finding detected `ago` before NOW, one exposure of it and that exposure's evaluation under `scheme` (none when
    `scheme` is None). `reachable` and `exploitable` add a person's analysis record of the exposure; `inputs` names the
    factors given a method's CITES_INPUT edge."""
    payload: dict[str, Any] = {"source": "t", "source_key": key, "name": key, "status": "open"}
    if ago is not None:
        payload["first_detected_at"] = (NOW - ago).isoformat()
    finding = _node(FINDING, payload)
    x = exposure(finding, status=exposure_status)
    if reachable is not None:
        reachability(x, reachable, analyzed_at="2026-10-20T08:00:00+00:00")
    if exploitable is not None:
        exploitability(x, exploitable, analyzed_at="2026-10-20T08:00:00+00:00")
    if scheme is not None:
        evaluated = evaluation(x, scheme, **fields)
        for factor in inputs:
            back_with_input(evaluated, factor)
    return finding


def keys(result: dict[str, Any]) -> list[str]:
    return [r["finding_source_key"] for r in result["rows"]]


def due(view: str, **inputs: Any) -> dict[str, Any]:
    return clocks.vdr_deadlines(None, {"view": view, "now": NOW.isoformat(), "scheme": SCHEME, **inputs}, db_alias="default")  # type: ignore[arg-type]


def incidents(view: str, **inputs: Any) -> dict[str, Any]:
    return clocks.vdr_incidents(None, {"view": view, "scheme": SCHEME, **inputs}, db_alias="default")  # type: ignore[arg-type]


class TestDeadlines:
    @pytest.mark.spec("req-fedramp-20x-vdr-deadlines-2")
    def test_class_d_remediation_is_detection_plus_twelve_hours(self) -> None:
        make("a", ago=timedelta(hours=3))
        (row,) = due("remediation_due")["rows"]
        assert (row["hours"], row["bound"], row["anchor"]) == (12, True, "first_detected_at")
        assert row["due_at"] == (NOW - timedelta(hours=3) + timedelta(hours=12)).isoformat()
        assert (row["remaining_hours"], row["overdue"]) == (9.0, False)
        assert row["class_source"] == "assumed"

    @pytest.mark.spec("req-fedramp-20x-vdr-deadlines-2")
    def test_the_class_is_an_input(self) -> None:
        make("a")
        (row,) = due("remediation_due", fedramp_class="a")["rows"]
        assert row["hours"] == deadlines.deadline_hours("a", "N5", "lev_irv")

    @pytest.mark.spec("req-fedramp-20x-vdr-deadlines-9")
    def test_a_class_in_upper_case_reads_as_lower_case(self) -> None:
        make("a")
        (upper,) = due("remediation_due", fedramp_class="A")["rows"]
        (lower,) = due("remediation_due", fedramp_class="a")["rows"]
        assert upper == lower and upper["fedramp_class"] == "a"
        assert deadlines.deadline_hours("C", "N5", "lev_irv") == deadlines.deadline_hours("c", "N5", "lev_irv")
        assert deadlines.evaluation_hours("D") == deadlines.evaluation_hours("d")
        assert keys(incidents("internet_reachable", fedramp_class="B")) == keys(incidents("internet_reachable", fedramp_class="b"))
        for bad in ("E", "aa", " a", "Ab"):
            with pytest.raises(ValueError, match="fedramp_class"):
                due("remediation_due", fedramp_class=bad)
        with pytest.raises(ValueError, match="FedRAMP class"):
            deadlines.deadline_hours("E", "N5", "lev_irv")

    @pytest.mark.spec("req-fedramp-20x-vdr-deadlines-1")
    def test_overdue_is_the_due_list_past_its_deadline(self) -> None:
        make("late", ago=timedelta(hours=13))
        make("ok", ago=timedelta(hours=2))
        assert keys(due("remediation_due")) == ["late", "ok"]
        assert keys(due("remediation_overdue")) == ["late"]

    @pytest.mark.spec("req-fedramp-20x-vdr-deadlines-3")
    def test_an_unobserved_detection_time_is_listed_and_in_no_overdue_search(self) -> None:
        make("none", ago=None)
        assert keys(due("detection_unobserved")) == ["none"]
        (row,) = due("detection_unobserved")["rows"]
        assert (row["hours"], row["due_at"], row["overdue"]) == (None, None, None)
        for view in ("remediation_due", "remediation_overdue", "evaluation_overdue", "acceptance_reached", "evaluated"):
            assert keys(due(view)) == []

    @pytest.mark.spec("req-fedramp-20x-vdr-deadlines-6")
    def test_a_timestamp_alone_does_not_complete_an_evaluation(self) -> None:
        make("a", ago=timedelta(hours=49), pain="N2", reachable=False, exploitable=False, **WHO)  # PAIN not method-backed
        (row,) = due("evaluation_overdue")["rows"]
        assert row["complete"] is False
        assert row["hours"] == deadlines.evaluation_hours("d") == 48

    @pytest.mark.spec("req-fedramp-20x-vdr-deadlines-6")
    def test_the_evaluation_deadline_is_not_overdue_before_it(self) -> None:
        make("a", ago=timedelta(hours=47))
        assert keys(due("evaluation_overdue")) == []

    @pytest.mark.spec("req-fedramp-20x-vdr-deadlines-4")
    def test_acceptance_counts_192_days_from_detection(self) -> None:
        make("old", ago=timedelta(days=193))
        make("young", ago=timedelta(days=191))
        assert deadlines.acceptance_hours() == 4608
        assert keys(due("acceptance_reached")) == ["old"]

    @pytest.mark.spec("req-fedramp-20x-vdr-deadlines-4")
    @pytest.mark.spec("req-fedramp-20x-vdr-effective-4")
    def test_setting_a_factor_never_removes_a_deadline_and_the_anchor_stays_detection(self) -> None:
        make("set", ago=timedelta(hours=13), pain="N1", **WHO)
        make("blank", ago=timedelta(hours=13))
        assert keys(due("remediation_overdue")) == ["blank", "set"]
        assert keys(due("evaluated")) == ["set"]
        (row,) = due("evaluated")["rows"]
        assert (row["bound"], row["factors_set"], row["hours"]) == (True, ["pain"], 12)
        assert row["first_detected_at"] == (NOW - timedelta(hours=13)).isoformat()  # not evaluated_at

    @pytest.mark.spec("req-fedramp-20x-vdr-effective-8")
    @pytest.mark.spec("req-fedramp-20x-vdr-deadlines-8")
    def test_every_open_exposure_is_a_row_and_only_the_requested_schemes_evaluation_is_joined(self) -> None:
        make("a")
        make("other", scheme="algo2")
        make("closed", exposure_status="closed")
        for scheme, joined in ((SCHEME, "a"), ("algo2", "other")):
            rows = due("remediation_due", scheme=scheme)["rows"]
            assert [r["finding_source_key"] for r in rows] == ["a", "other"]
            assert {r["finding_source_key"] for r in rows if r["evaluation_id"] is not None} == {joined}
            assert {r["scheme"] for r in rows} == {scheme}

    @pytest.mark.spec("req-fedramp-20x-vdr-effective-8")
    @pytest.mark.parametrize("runner", ["vdr_deadlines", "vdr_incidents", "vdr_summary"])
    @pytest.mark.parametrize("scheme", ["omitted", None])
    def test_a_run_without_a_scheme_is_refused_naming_it(self, runner: str, scheme: Any) -> None:
        make("a")
        given: dict[str, Any] = {} if scheme == "omitted" else {"scheme": scheme}
        if runner != "vdr_summary":
            given["view"] = "remediation_due" if runner == "vdr_deadlines" else "internet_reachable"
        with pytest.raises(ValueError, match="scheme is required"):
            getattr(clocks, runner)(None, given, db_alias="default")

    @pytest.mark.spec("req-fedramp-20x-vdr-effective-8")
    def test_the_input_schemas_require_scheme_and_default_none(self) -> None:
        for schema in (clocks.DEADLINES_INPUT_SCHEMA, clocks.INCIDENTS_INPUT_SCHEMA, clocks.SUMMARY_INPUT_SCHEMA):
            assert schema["required"] == ["scheme"]
            assert "default" not in schema["properties"]["scheme"]

    @pytest.mark.spec("req-fedramp-20x-vdr-deadlines-1")
    def test_nothing_is_stored(self) -> None:
        make("a", ago=timedelta(hours=20))
        before = Entity.objects.count()
        due("remediation_overdue")
        assert Entity.objects.count() == before

    @pytest.mark.spec("req-fedramp-20x-vdr-deadlines-1")
    def test_the_most_overdue_comes_first_so_a_cut_drops_the_least_urgent(self) -> None:
        make("a-late", ago=timedelta(hours=10))
        make("z-latest", ago=timedelta(hours=40))
        make("m-mid", ago=timedelta(hours=20))
        result = due("remediation_due", max_results=2)
        assert keys(result) == ["z-latest", "m-mid"]
        assert result["info"]["total_rows"] == 3 and "rows_omitted" in result["warnings"]

    @pytest.mark.spec("req-fedramp-20x-vdr-deadlines-1")
    @pytest.mark.parametrize(
        "bad",
        [
            {"view": "nope"}, {"bogus": 1}, {"now": "yesterday"}, {"now": 5}, {"max_results": 0}, {"max_results": -1},
            {"max_results": 5001}, {"max_results": True}, {"fedramp_class": "z"}, {"scheme": ""},
        ],
    )  # fmt: skip
    def test_bad_inputs_are_refused(self, bad: dict[str, Any]) -> None:
        with pytest.raises(ValueError):  # noqa: PT011
            clocks.vdr_deadlines(None, {"scheme": SCHEME, **bad}, db_alias="default")  # type: ignore[arg-type]


class TestIncidents:
    @pytest.mark.spec("req-fedramp-20x-vdr-incidents-1")
    def test_an_all_null_evaluation_is_an_internet_reachable_incident_at_class_d(self) -> None:
        make("a")
        (row,) = incidents("internet_reachable")["rows"]
        assert (row["rule"], row["modal"], row["pain"], row["pain_source"]) == ("VER-TFR-IRI", "SHOULD", "N5", "assumed")
        assert (row["likely_exploitable"], row["internet_reachable"]) == (True, True)
        assert incidents("non_internet_reachable")["rows"] == []

    @pytest.mark.spec("req-fedramp-20x-vdr-incidents-3")
    @pytest.mark.parametrize(
        ("fedramp_class", "iri", "nri"),
        [("a", "MAY", "MAY"), ("b", "MAY", "MAY"), ("c", "SHOULD", "MAY"), ("d", "SHOULD", "SHOULD")],
    )
    def test_the_modal_follows_the_class(self, fedramp_class: str, iri: str, nri: str) -> None:
        make("a", reachable=False)
        make("b")
        assert incidents("internet_reachable", fedramp_class=fedramp_class)["rows"][0]["modal"] == iri
        assert incidents("non_internet_reachable", fedramp_class=fedramp_class)["rows"][0]["modal"] == nri

    @pytest.mark.spec("req-fedramp-20x-vdr-incidents-2")
    @pytest.mark.spec("req-fedramp-20x-vdr-incidents-4")
    def test_a_recorded_unreachable_moves_the_finding_to_the_other_search(self) -> None:
        make("a", reachable=False)
        assert keys(incidents("internet_reachable")) == []
        (row,) = incidents("non_internet_reachable")["rows"]
        assert (row["rule"], row["internet_reachable"], row["pain"]) == ("VER-TFR-NRI", False, "N5")

    @pytest.mark.spec("req-fedramp-20x-vdr-incidents-4")
    def test_a_recorded_not_likely_exploitable_leaves_both(self) -> None:
        make("a", exploitable=False)
        make("b", exploitable=False, reachable=False)
        assert keys(incidents("internet_reachable")) == [] and keys(incidents("non_internet_reachable")) == []

    @pytest.mark.spec("req-fedramp-20x-vdr-incidents-5")
    @pytest.mark.spec("req-fedramp-20x-vdr-effective-6")
    def test_an_unsupported_pain_still_reads_as_the_worst_case_and_is_reported(self) -> None:
        make("a", pain="N2", **WHO)  # set by a person on a scheme no method backs
        (row,) = incidents("internet_reachable")["rows"]
        assert (row["pain"], row["pain_source"], row["unsupported"]) == ("N5", "assumed", ["pain"])

    @pytest.mark.spec("req-fedramp-20x-vdr-reachability-5")
    @pytest.mark.spec("req-fedramp-20x-vdr-deadlines-8")
    def test_no_record_and_no_evaluation_reads_as_reachable_and_likely_exploitable(self) -> None:
        make("a", scheme=None)
        (row,) = incidents("internet_reachable")["rows"]
        assert (row["likely_exploitable"], row["internet_reachable"], row["pain"]) == (True, True, "N5")
        assert (row["evaluation_id"], row["unsupported"]) == (None, [])
        (due_row,) = due("remediation_due")["rows"]
        assert (due_row["evaluation_id"], due_row["complete"], due_row["factors_set"]) == (None, False, [])

    @pytest.mark.spec("req-fedramp-20x-vdr-incidents-3")
    @pytest.mark.parametrize("bad", [{"max_results": 0}, {"fedramp_class": "z"}, {"view": "x"}])
    def test_bad_inputs_are_refused_not_read_as_may(self, bad: dict[str, Any]) -> None:
        with pytest.raises(ValueError):  # noqa: PT011
            clocks.vdr_incidents(None, {"scheme": SCHEME, **bad}, db_alias="default")  # type: ignore[arg-type]

    @pytest.mark.spec("req-fedramp-20x-vdr-effective-8")
    @pytest.mark.spec("req-fedramp-20x-vdr-deadlines-8")
    def test_every_open_exposure_is_a_row_and_only_the_requested_schemes_evaluation_is_joined(self) -> None:
        make("a")
        make("other", scheme="algo2")
        make("closed", exposure_status="closed")
        for scheme, joined in ((SCHEME, "a"), ("algo2", "other")):
            rows = incidents("internet_reachable", scheme=scheme)["rows"]
            assert [r["finding_source_key"] for r in rows] == ["a", "other"]
            assert {r["finding_source_key"] for r in rows if r["evaluation_id"] is not None} == {joined}


METHOD = {"evaluator": "algo", "evaluated_at": "2026-10-20T09:00:00+00:00"}


@pytest.fixture
def algo(method_registry: Any) -> Any:
    method_registry.register_method(scheme="algo", evaluator="algo", collector=("tests", "algo"), documented_defaults=())
    return method_registry


class TestMethodResults:
    @pytest.mark.spec("req-fedramp-20x-vdr-method-5")
    @pytest.mark.spec("req-fedramp-20x-vdr-incidents-2")
    @pytest.mark.parametrize(("pain", "iri"), [("N2", False), ("N3", False), ("N4", True), ("N5", True)])
    def test_a_backed_pain_places_the_internet_reachable_incident(self, algo: Any, pain: str, iri: bool) -> None:
        make("a", scheme="algo", pain=pain, inputs=("pain",), **METHOD)
        rows = incidents("internet_reachable", scheme="algo")["rows"]
        assert bool(rows) is iri
        if rows:
            assert (rows[0]["pain"], rows[0]["pain_source"]) == (pain, "backed")

    @pytest.mark.spec("req-fedramp-20x-vdr-method-5")
    @pytest.mark.parametrize(("pain", "nri"), [("N4", False), ("N5", True)])
    def test_a_backed_pain_below_n5_leaves_the_non_internet_reachable_incident(self, algo: Any, pain: str, nri: bool) -> None:
        make("a", scheme="algo", pain=pain, reachable=False, inputs=("pain",), **METHOD)
        assert bool(incidents("non_internet_reachable", scheme="algo")["rows"]) is nri

    @pytest.mark.spec("req-fedramp-20x-vdr-incidents-5")
    @pytest.mark.spec("req-fedramp-20x-vdr-effective-6")
    def test_an_unbacked_pain_reads_as_n5(self, algo: Any) -> None:
        make("a", scheme="algo", pain="N2", **METHOD)  # no input edge
        (row,) = incidents("internet_reachable", scheme="algo")["rows"]
        assert (row["pain"], row["pain_source"], row["unsupported"]) == ("N5", "assumed", ["pain"])

    @pytest.mark.spec("req-fedramp-20x-vdr-effective-6")
    @pytest.mark.spec("req-fedramp-20x-vdr-incidents-6")
    def test_an_unregistered_scheme_backs_no_pain_in_the_incident_search(self, method_registry: Any) -> None:
        make("a", scheme="algo", pain="N2", inputs=("pain",), **METHOD)
        (row,) = incidents("internet_reachable", scheme="algo")["rows"]
        assert (row["pain"], row["internet_reachable"], row["unsupported"]) == ("N5", True, ["pain"])

    @pytest.mark.spec("req-fedramp-20x-vdr-effective-6")
    @pytest.mark.spec("req-fedramp-20x-vdr-incidents-6")
    def test_another_evaluator_backs_nothing_in_the_incident_search(self, algo: Any) -> None:
        make(
            "a", scheme="algo", pain="N2", inputs=("pain",), evaluator="not.algo", evaluated_at=METHOD["evaluated_at"],
        )  # fmt: skip
        (row,) = incidents("internet_reachable", scheme="algo")["rows"]
        assert (row["pain"], row["likely_exploitable"], row["unsupported"]) == ("N5", True, ["pain"])

    @pytest.mark.spec("req-fedramp-20x-vdr-incidents-4")
    @pytest.mark.spec("req-fedramp-20x-vdr-exploitability-3")
    def test_a_recorded_not_likely_exploitable_leaves_both_whatever_the_method_backs(self, algo: Any) -> None:
        make("a", scheme="algo", pain="N5", exploitable=False, inputs=("pain",), **METHOD)
        assert incidents("internet_reachable", scheme="algo")["rows"] == []
        assert incidents("non_internet_reachable", scheme="algo")["rows"] == []

    @pytest.mark.spec("req-fedramp-20x-vdr-deadlines-6")
    @pytest.mark.spec("req-fedramp-20x-vdr-effective-4")
    def test_a_fully_backed_evaluation_is_complete_and_still_has_its_worst_case_deadline(self, algo: Any) -> None:
        make("a", ago=timedelta(hours=60), scheme="algo", reachable=False, exploitable=False, pain="N2", inputs=("pain",), **METHOD)
        assert keys(due("evaluation_overdue", scheme="algo")) == []
        (row,) = due("remediation_overdue", scheme="algo")["rows"]
        assert (row["complete"], row["hours"], row["bound"]) == (True, 12, True)

    @pytest.mark.spec("req-fedramp-20x-vdr-deadlines-6")
    @pytest.mark.parametrize("missing", ["pain", "reachability", "exploitability"])
    def test_missing_any_one_of_the_three_is_not_complete(self, algo: Any, missing: str) -> None:
        make(
            "a", ago=timedelta(hours=60), scheme="algo", pain="N2",
            inputs=() if missing == "pain" else ("pain",),
            reachable=None if missing == "reachability" else False,
            exploitable=None if missing == "exploitability" else False,
            **METHOD,
        )  # fmt: skip
        assert keys(due("evaluation_overdue", scheme="algo")) == ["a"]
        (row,) = due("remediation_overdue", scheme="algo")["rows"]
        assert row["complete"] is False

    @pytest.mark.spec("req-fedramp-20x-vdr-deadlines-6")
    def test_both_records_with_no_evaluation_is_not_complete(self, algo: Any) -> None:
        make("a", ago=timedelta(hours=60), scheme=None, reachable=False, exploitable=False)
        (row,) = due("evaluation_overdue", scheme="algo")["rows"]
        assert (row["complete"], row["evaluation_id"]) == (False, None)


class TestOneRowPerExposure:
    @pytest.mark.spec("req-fedramp-20x-vdr-deadlines-8")
    def test_each_exposure_of_a_finding_is_its_own_row_naming_what_it_is_about(self) -> None:
        f = _node(FINDING, {"source": "t", "source_key": "f", "name": "f", "status": "open", "first_detected_at": (NOW - timedelta(hours=1)).isoformat()})
        for container in ("c1", "c2"):
            evaluation(exposure(f, owner_kind="container", owner_ref=container, container_ref=container), SCHEME)
        for which in (due("remediation_due"), incidents("internet_reachable")):
            rows = which["rows"]
            assert len(rows) == 2 and len({r["exposure_id"] for r in rows}) == 2
            assert {r["container_ref"] for r in rows} == {"c1", "c2"}
            for r in rows:
                assert {"finding_id", "component_ref", "component", "owner_kind", "owner_ref", "owner", "container", "exposure"} <= set(r)
                assert r["finding_id"] == str(f.pk)


class TestOneFinding:
    @pytest.mark.spec("req-fedramp-20x-vdr-deadlines-7")
    def test_entity_id_limits_the_deadline_rows_to_one_finding(self) -> None:
        keep = make("keep", ago=timedelta(hours=3))
        make("other", ago=timedelta(hours=3))
        assert keys(due("remediation_due")) == ["keep", "other"]
        assert keys(due("remediation_due", entity_id=str(keep.pk))) == ["keep"]

    @pytest.mark.spec("req-fedramp-20x-vdr-deadlines-7")
    def test_entity_id_gives_every_exposure_of_that_finding(self) -> None:
        keep = make("keep", ago=timedelta(hours=3))
        evaluation(exposure(keep, owner_kind="container", owner_ref="c2", container_ref="c2"), SCHEME)
        make("other", ago=timedelta(hours=3))
        assert keys(due("remediation_due", entity_id=str(keep.pk))) == ["keep", "keep"]
        assert keys(incidents("internet_reachable", entity_id=str(keep.pk))) == ["keep", "keep"]

    @pytest.mark.spec("req-fedramp-20x-vdr-deadlines-7")
    def test_entity_id_limits_the_incident_rows_to_one_finding(self) -> None:
        keep = make("keep")
        make("other")
        assert keys(incidents("internet_reachable", entity_id=str(keep.pk))) == ["keep"]

    @pytest.mark.spec("req-fedramp-20x-vdr-deadlines-7")
    @pytest.mark.parametrize("bad", ["", 5])
    def test_a_bad_entity_id_is_refused(self, bad: Any) -> None:
        with pytest.raises(ValueError, match="entity_id"):
            clocks.vdr_deadlines(None, {"entity_id": bad, "scheme": SCHEME}, db_alias="default")  # type: ignore[arg-type]


class TestSummary:
    def counts(self, **inputs: Any) -> dict[str, Any]:
        return clocks.vdr_summary(None, {"now": NOW.isoformat(), "scheme": SCHEME, **inputs}, db_alias="default")["rows"][0]  # type: ignore[arg-type]

    @pytest.mark.spec("req-fedramp-20x-vdr-summary-1")
    def test_counts_match_the_lists_they_summarise(self) -> None:
        make("late", ago=timedelta(hours=60))
        make("young", ago=timedelta(hours=2))
        make("nodate", ago=None)
        make("set", ago=timedelta(hours=13), pain="N1", **WHO)
        c = self.counts()
        assert c["evaluations"] == c["exposures"] == 4
        for view in ("evaluation_overdue", "remediation_overdue", "acceptance_reached", "evaluated", "detection_unobserved"):
            assert c[view] == len(due(view)["rows"]), view
        for view in clocks.INCIDENT_VIEWS:
            assert c[f"incidents_{view}"] == len(incidents(view)["rows"]), view
        assert (c["detection_unobserved"], c["evaluated"]) == (1, 1)

    @pytest.mark.spec("req-fedramp-20x-vdr-summary-2")
    def test_by_view_lists_every_count_as_a_row(self) -> None:
        make("a", ago=timedelta(hours=60))
        rows = clocks.vdr_summary(None, {"view": "by_view", "now": NOW.isoformat(), "scheme": SCHEME}, db_alias="default")["rows"]  # type: ignore[arg-type]
        assert [r["view"] for r in rows][:3] == ["exposures", "evaluations", "evaluation_overdue"] and len(rows) == 9
        assert all(isinstance(r["count"], int) and r["label"] for r in rows)

    @pytest.mark.spec("req-fedramp-20x-vdr-summary-3")
    def test_an_empty_grid_is_zeros_not_missing(self) -> None:
        assert set(self.counts().values()) == {0}

    @pytest.mark.spec("req-fedramp-20x-vdr-summary-4")
    @pytest.mark.parametrize("bad", [{"view": "x"}, {"bogus": 1}, {"fedramp_class": "z"}])
    def test_bad_input_is_refused(self, bad: dict[str, Any]) -> None:
        with pytest.raises(ValueError):  # noqa: PT011
            clocks.vdr_summary(None, {"scheme": SCHEME, **bad}, db_alias="default")  # type: ignore[arg-type]

    @pytest.mark.spec("req-fedramp-20x-vdr-summary-4")
    @pytest.mark.spec("req-fedramp-20x-vdr-effective-8")
    def test_a_summary_without_a_scheme_is_refused(self) -> None:
        with pytest.raises(ValueError, match="scheme is required"):
            clocks.vdr_summary(None, {"view": "counts"}, db_alias="default")  # type: ignore[arg-type]

    @pytest.mark.spec("req-fedramp-20x-vdr-summary-5")
    def test_an_unevaluated_open_exposure_counts_in_exposures_not_evaluations(self) -> None:
        make("evaluated", ago=timedelta(hours=60))
        make("unevaluated", ago=timedelta(hours=60), scheme=None)
        make("elsewhere", ago=timedelta(hours=60), scheme="algo2")
        make("closed", exposure_status="closed")
        c = self.counts()
        assert (c["exposures"], c["evaluations"]) == (3, 1)
        assert c["exposures"] >= c["evaluations"]
        # every open exposure is in the worst-case lists, evaluated or not
        assert c["remediation_overdue"] == c["evaluation_overdue"] == c["incidents_internet_reachable"] == 3

    @pytest.mark.spec("req-fedramp-20x-vdr-summary-5")
    def test_it_is_registered_and_writes_nothing(self) -> None:
        from tap_grid.registry import get_search_runner

        assert get_search_runner("tap_plugin.fedramp_20x_vdr.searches.clocks:vdr-summary") is clocks.vdr_summary
        make("a")
        before = Entity.objects.count()
        self.counts()
        assert Entity.objects.count() == before


class TestSurface:
    @pytest.mark.spec("req-fedramp-20x-vdr-deadlines-5")
    def test_the_runners_are_registered_and_run_through_the_search_service(self) -> None:
        from tap_grid.registry import get_search_runner

        assert get_search_runner("tap_plugin.fedramp_20x_vdr.searches.clocks:vdr-deadlines") is clocks.vdr_deadlines
        assert get_search_runner("tap_plugin.fedramp_20x_vdr.searches.clocks:vdr-incidents") is clocks.vdr_incidents
        make("a")
        search = Search(
            search_type="module",
            root="node",
            name="vdr-incidents",
            definition={"runner_key": "tap_plugin.fedramp_20x_vdr.searches.clocks:vdr-incidents"},
            input_schema=clocks.INCIDENTS_INPUT_SCHEMA,
        )
        assert len(execute_search(search, {"scheme": SCHEME})["rows"]) == 1

    @pytest.mark.spec("req-fedramp-20x-vdr-effective-8")
    def test_neither_runner_filters_on_the_scheme_dimension(self) -> None:
        text = Path(clocks.__file__).read_text(encoding="utf-8")
        assert "vdr.scheme" not in text.replace("`vdr.scheme`", "")


class TestSummaryReadsOnce:
    @pytest.mark.spec("req-fedramp-20x-vdr-summary-1")
    def test_the_open_exposures_are_read_once_for_all_the_counts(self, monkeypatch: pytest.MonkeyPatch) -> None:
        make("a", ago=timedelta(hours=60))
        calls = {"n": 0}
        real = clocks._open_exposures

        def counting(*args: Any, **kwargs: Any) -> Any:
            calls["n"] += 1
            return real(*args, **kwargs)

        monkeypatch.setattr(clocks, "_open_exposures", counting)
        clocks.vdr_summary(None, {"now": NOW.isoformat(), "scheme": SCHEME}, db_alias="default")  # type: ignore[arg-type]
        assert calls["n"] == 1
