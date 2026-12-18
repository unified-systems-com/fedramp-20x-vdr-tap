"""The backed value of a factor (`req-fedramp-20x-vdr-pain-9`, `-pain-4`, `-method-3`, `-reachability-5`, `-exploitability-3`).

The two flags are the analysis resolutions, the same under every scheme; PAIN is the scheme's method-backed level.
"""

from __future__ import annotations

from typing import Any

import pytest
import tap_plugin.compliance_core.models as compliance  # noqa: F401 - trigger model registration
import tap_plugin.fedramp_20x_vdr.models as vdr  # noqa: F401 - trigger model registration
from tap_plugin.fedramp_20x_vdr.evaluations import backed_factors
from tap_plugin.fedramp_20x_vdr.tests.grid import (
    EVALUATES,
    RETIRED_INPUT,
    back_with_input,
    evaluation,
    evidence,
    exploitability,
    exposure,
    finding,
    reachability,
)

from tap_grid.models import Entity
from tap_grid.services import create_edge

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])

WHO = {"evaluator": "a.reviewer", "evaluated_at": "2026-10-20T09:00:00+00:00"}
METHOD = {"evaluator": "algo", "evaluated_at": "2026-11-29T09:00:00+00:00"}
NONE = {"likely_exploitable": None, "internet_reachable": None, "pain": None}


def _all(x: Entity, scheme: str) -> dict[str, Any]:
    return backed_factors([str(x.pk)], scheme=scheme)[str(x.pk)]


@pytest.fixture
def algo(method_registry: Any) -> Any:
    method_registry.register_method(scheme="algo", evaluator="algo", collector=("tests", "algo"), documented_defaults=())
    return method_registry


@pytest.mark.spec("req-fedramp-20x-vdr-pain-9")
@pytest.mark.spec("req-fedramp-20x-vdr-reachability-5")
def test_an_exposure_with_no_evaluation_and_no_record_has_no_backed_value() -> None:
    assert _all(exposure(finding("a")), "algo") == NONE


@pytest.mark.spec("req-fedramp-20x-vdr-pain-9")
def test_a_null_pain_is_none_even_with_an_evaluation(algo: Any) -> None:
    x = exposure(finding("a"))
    evaluation(x, "algo", **METHOD)
    assert _all(x, "algo") == NONE


@pytest.mark.spec("req-fedramp-20x-vdr-pain-9")
def test_a_pain_without_backing_is_none(algo: Any) -> None:
    x = exposure(finding("a"))
    evaluation(x, "algo", pain="N2", **METHOD)
    assert _all(x, "algo") == NONE


@pytest.mark.spec("req-fedramp-20x-vdr-pain-4")
@pytest.mark.spec("req-fedramp-20x-vdr-reachability-5")
@pytest.mark.parametrize("value", [True, False])
def test_a_reachability_record_is_returned_as_it_is(value: bool) -> None:
    x = exposure(finding("a"))
    reachability(x, value)
    assert _all(x, "algo") == {**NONE, "internet_reachable": value}


@pytest.mark.spec("req-fedramp-20x-vdr-exploitability-3")
@pytest.mark.parametrize("analyzer", ["a.person", "kev_epss"])
@pytest.mark.parametrize("value", [True, False])
def test_likely_exploitable_comes_from_the_exploitability_record(analyzer: str, value: bool) -> None:
    """A person's record and the kev_epss action's record each set the flag; nothing else is read."""
    x = exposure(finding("a"))
    assert _all(x, "algo")["likely_exploitable"] is None
    exploitability(x, value, analyzer=analyzer)
    assert _all(x, "algo")["likely_exploitable"] is value


@pytest.mark.spec("req-fedramp-20x-vdr-exploitability-3")
def test_nothing_on_the_evaluation_changes_the_flags(algo: Any) -> None:
    """A fully method-backed evaluation sets PAIN only: the flags stay the records' (here: none, then the record's)."""
    x = exposure(finding("a"))
    e = evaluation(x, "algo", pain="N1", **METHOD)
    back_with_input(e, "pain")
    assert _all(x, "algo") == {**NONE, "pain": "N1"}
    exploitability(x, False)
    assert _all(x, "algo") == {**NONE, "pain": "N1", "likely_exploitable": False}


@pytest.mark.spec("req-fedramp-20x-vdr-exploitability-3")
def test_a_kev_epss_record_yields_to_any_other_analyzer() -> None:
    x = exposure(finding("a"))
    exploitability(x, True, analyzer="kev_epss")
    exploitability(x, False, analyzer="a.person")
    assert _all(x, "algo")["likely_exploitable"] is False


@pytest.mark.spec("req-fedramp-20x-vdr-reachability-5")
def test_a_record_made_before_the_exposure_reopened_reads_as_not_analyzed() -> None:
    x = exposure(finding("a"), opened_at="2026-11-29T10:00:00+00:00")
    reachability(x, False, analyzed_at="2026-11-29T09:00:00+00:00")
    exploitability(x, False, analyzed_at="2026-11-29T09:00:00+00:00")
    assert _all(x, "algo") == NONE


@pytest.mark.spec("req-fedramp-20x-vdr-pain-4")
@pytest.mark.spec("req-fedramp-20x-vdr-method-4")
def test_the_flags_are_the_same_under_every_scheme_and_pain_only_under_its_own(algo: Any) -> None:
    x = exposure(finding("a"))
    reachability(x, False)
    exploitability(x, True)
    back_with_input(evaluation(x, "algo", pain="N2", **METHOD), "pain")
    assert _all(x, "algo") == {"likely_exploitable": True, "internet_reachable": False, "pain": "N2"}
    assert _all(x, "other") == {"likely_exploitable": True, "internet_reachable": False, "pain": None}


@pytest.mark.spec("req-fedramp-20x-vdr-effective-8")
def test_backed_factors_without_a_scheme_is_refused_naming_it() -> None:
    x = str(exposure(finding("a")).pk)
    with pytest.raises(TypeError, match="scheme"):
        backed_factors([x])  # type: ignore[call-arg]
    for missing in (None, ""):
        with pytest.raises(ValueError, match="scheme is required"):
            backed_factors([x], scheme=missing)  # type: ignore[arg-type]


@pytest.mark.spec("req-fedramp-20x-vdr-pain-9")
def test_every_requested_exposure_is_answered_and_the_effective_value_is_none_read_as_the_worst_case() -> None:
    a, b = exposure(finding("a")), exposure(finding("b"))
    got = backed_factors([str(a.pk), str(b.pk)], scheme="algo")
    assert set(got) == {str(a.pk), str(b.pk)}
    worst = {"likely_exploitable": True, "internet_reachable": True, "pain": "N5"}
    assert {f: (worst[f] if v is None else v) for f, v in got[str(a.pk)].items()} == worst


@pytest.mark.spec("req-fedramp-20x-vdr-pain-9")
def test_if_two_evaluations_of_one_scheme_disagree_the_higher_pain_wins(algo: Any) -> None:
    """Two evaluations of one scheme naming one exposure is a hand-made defect (the key forbids it); if it happens, the
    higher backed PAIN wins."""
    f = finding("a")
    x = exposure(f)
    y = exposure(f, owner_kind="container", owner_ref="c", container_ref="c")  # only to give the second a key
    for of, pain in ((x, "N2"), (y, "N4")):
        e = evaluation(of, "algo", pain=pain, **METHOD)
        back_with_input(e, "pain")
        if of is y:
            create_edge(e, x, EVALUATES)
    assert _all(x, "algo") == {**NONE, "pain": "N4"}


@pytest.mark.spec("req-fedramp-20x-vdr-pain-9")
def test_no_exposures_is_an_empty_answer() -> None:
    assert backed_factors([], scheme="algo") == {}


@pytest.mark.spec("req-fedramp-20x-vdr-evidence-6")
def test_a_person_cannot_back_pain() -> None:
    """Only the registered method backs PAIN: a value a person set on an unregistered scheme reads as unset."""
    x = exposure(finding("a"))
    evaluation(x, "by-hand", pain="N2", **WHO)
    assert _all(x, "by-hand") == NONE


class TestMethodBacking:
    """req-fedramp-20x-vdr-method-3: a registered method backs the PAIN it sets with CITES_INPUT."""

    @pytest.mark.spec("req-fedramp-20x-vdr-method-3")
    @pytest.mark.spec("req-fedramp-20x-vdr-pain-9")
    def test_a_registered_method_with_an_input_edge_backs_pain(self, algo: Any) -> None:
        x = exposure(finding("a"))
        back_with_input(evaluation(x, "algo", pain="N2", **METHOD), "pain")
        assert _all(x, "algo") == {**NONE, "pain": "N2"}

    @pytest.mark.spec("req-fedramp-20x-vdr-method-3")
    def test_the_value_without_the_edge_is_unset(self, algo: Any) -> None:
        x = exposure(finding("a"))
        evaluation(x, "algo", pain="N2", **METHOD)
        assert _all(x, "algo") == NONE

    @pytest.mark.spec("req-fedramp-20x-vdr-method-3")
    def test_the_edge_with_evaluated_at_null_is_unset(self, algo: Any) -> None:
        x = exposure(finding("a"))
        back_with_input(evaluation(x, "algo", pain="N2", evaluator="algo"), "pain")
        assert _all(x, "algo") == NONE

    @pytest.mark.spec("req-fedramp-20x-vdr-method-3")
    def test_the_edge_on_an_unregistered_scheme_is_unset(self, method_registry: Any) -> None:
        x = exposure(finding("a"))
        back_with_input(evaluation(x, "algo", pain="N2", **METHOD), "pain")
        assert _all(x, "algo") == NONE

    @pytest.mark.spec("req-fedramp-20x-vdr-method-3")
    def test_the_edge_with_another_evaluator_is_unset(self, algo: Any) -> None:
        x = exposure(finding("a"))
        e = evaluation(x, "algo", pain="N2", evaluator="someone.else", evaluated_at=METHOD["evaluated_at"])
        back_with_input(e, "pain")
        assert _all(x, "algo") == NONE

    @pytest.mark.spec("req-fedramp-20x-vdr-method-3")
    def test_an_evaluation_made_before_the_exposure_reopened_backs_nothing(self, algo: Any) -> None:
        f = finding("a")
        x = exposure(f, opened_at="2026-11-29T10:00:00+00:00")  # reopened after the method's run at 09:00
        back_with_input(evaluation(x, "algo", pain="N2", **METHOD), "pain")
        assert _all(x, "algo") == NONE

    @pytest.mark.spec("req-fedramp-20x-vdr-method-3")
    def test_an_evaluation_made_at_the_opening_instant_counts(self, algo: Any) -> None:
        x = exposure(finding("a"), opened_at=METHOD["evaluated_at"])
        back_with_input(evaluation(x, "algo", pain="N3", **METHOD), "pain")
        assert _all(x, "algo")["pain"] == "N3"

    @pytest.mark.spec("req-fedramp-20x-vdr-method-6")
    def test_a_default_backed_by_the_methods_policy_record_reads_as_backed(self, algo: Any) -> None:
        """A value from the method's documented default cites the method's seeded policy record, and counts."""
        x = exposure(finding("a"))
        policy = evidence("algo-policy-default")  # stands in for the method's seeded policy or calibration record
        back_with_input(evaluation(x, "algo", pain="N5", **METHOD), "pain", target=policy)
        assert _all(x, "algo")["pain"] == "N5"

    @pytest.mark.spec("req-fedramp-20x-vdr-method-4")
    def test_a_method_backing_is_read_only_under_its_own_scheme(self, algo: Any) -> None:
        x = exposure(finding("a"))
        back_with_input(evaluation(x, "algo", pain="N2", **METHOD), "pain")
        assert _all(x, "other") == NONE


@pytest.fixture
def documented(method_registry: Any) -> Any:
    """A method that documents two defaults."""
    method_registry.register_method(
        scheme="algo",
        evaluator="algo",
        collector=("tests", "algo"),
        documented_defaults=("missing_is_high", "unobserved_is_likely"),
    )
    return method_registry


class TestDocumentedDefaults:
    """req-fedramp-20x-vdr-method-6: a value resting on a documented default is backed by the column, with no edge."""

    @pytest.mark.spec("req-fedramp-20x-vdr-method-6")
    def test_a_declared_default_in_the_column_backs_pain(self, documented: Any) -> None:
        x = exposure(finding("a"))
        evaluation(x, "algo", pain="N5", method_defaults={"pain": ["missing_is_high"]}, **METHOD)
        assert _all(x, "algo") == {**NONE, "pain": "N5"}

    @pytest.mark.spec("req-fedramp-20x-vdr-method-6")
    def test_an_undeclared_name_backs_nothing(self, documented: Any) -> None:
        x = exposure(finding("a"))
        evaluation(x, "algo", pain="N5", method_defaults={"pain": ["missing_is_high", "invented"]}, **METHOD)
        assert _all(x, "algo") == NONE  # fail closed: one undeclared name and the factor is unbacked

    @pytest.mark.spec("req-fedramp-20x-vdr-method-6")
    def test_the_column_obeys_the_same_bounds_as_an_edge(self, documented: Any) -> None:
        names = {"pain": ["missing_is_high"]}
        late = exposure(finding("a"), opened_at="2026-11-29T10:00:00+00:00")  # reopened after the run
        evaluation(late, "algo", pain="N5", method_defaults=names, **METHOD)
        stranger = exposure(finding("b"))
        evaluation(stranger, "algo", pain="N5", method_defaults=names, evaluator="someone.else", evaluated_at=METHOD["evaluated_at"])
        assert _all(late, "algo") == NONE and _all(stranger, "algo") == NONE

    @pytest.mark.spec("req-fedramp-20x-vdr-method-6")
    def test_a_method_declaring_no_defaults_cannot_be_backed_by_the_column(self, algo: Any) -> None:
        x = exposure(finding("a"))
        evaluation(x, "algo", pain="N5", method_defaults={"pain": ["missing_is_high"]}, **METHOD)
        assert _all(x, "algo") == NONE


class TestRetiredInput:
    @pytest.mark.spec("req-fedramp-20x-vdr-method-9")
    def test_a_retired_per_factor_edge_backs_nothing(self, algo: Any) -> None:
        """Negative control on v0.3: this edge backed `pain` then; from v0.4.0 it backs nothing."""
        x = exposure(finding("a"))
        e = evaluation(x, "algo", pain="N3", **METHOD)
        create_edge(e, evidence("old-input"), RETIRED_INPUT, {"factor": "pain"})
        assert _all(x, "algo") == NONE
