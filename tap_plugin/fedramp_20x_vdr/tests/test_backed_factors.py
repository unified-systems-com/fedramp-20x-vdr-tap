"""The backed value of a factor (`req-fedramp-20x-vdr-pain-9`, `-effective-6`, `-pain-4`, `-method-3`)."""

from __future__ import annotations

from typing import Any

import pytest
import tap_plugin.compliance_core.models as compliance  # noqa: F401 - trigger model registration
import tap_plugin.fedramp_20x_vdr.models as vdr  # noqa: F401 - trigger model registration
from tap_plugin.fedramp_20x_vdr.evaluations import backed_factors
from tap_plugin.fedramp_20x_vdr.tests.grid import (
    CITES_FACTOR,
    EVALUATES,
    RETIRED_INPUT,
    back_with_evidence,
    back_with_input,
    evaluation,
    evidence,
    exposure,
    finding,
)

from tap_grid.models import Entity
from tap_grid.services import create_edge

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])

WHO = {"evaluator": "a.reviewer", "evaluated_at": "2026-10-20T09:00:00+00:00"}
METHOD = {"evaluator": "algo", "evaluated_at": "2026-11-29T09:00:00+00:00"}
NONE = {"likely_exploitable": None, "internet_reachable": None, "pain": None}


def _all(x: Entity, scheme: str = "max") -> dict[str, Any]:
    return backed_factors([str(x.pk)], scheme=scheme)[str(x.pk)]


@pytest.fixture
def algo(method_registry: Any) -> Any:
    method_registry.register_method(scheme="algo", evaluator="algo", collector=("tests", "algo"), accepts_evidence=False, documented_defaults=())
    return method_registry


@pytest.mark.spec("req-fedramp-20x-vdr-pain-9")
def test_an_exposure_with_no_evaluation_has_no_backed_value() -> None:
    assert _all(exposure(finding("a"))) == NONE


@pytest.mark.spec("req-fedramp-20x-vdr-pain-9")
def test_a_null_factor_is_none_even_with_an_evaluation() -> None:
    x = exposure(finding("a"))
    evaluation(x, **WHO)
    assert _all(x) == NONE


@pytest.mark.spec("req-fedramp-20x-vdr-pain-9")
@pytest.mark.spec("req-fedramp-20x-vdr-effective-6")
def test_a_value_without_evidence_is_none() -> None:
    x = exposure(finding("a"))
    evaluation(x, likely_exploitable=False, internet_reachable=False, pain="N2", **WHO)
    assert _all(x) == NONE


@pytest.mark.spec("req-fedramp-20x-vdr-pain-4")
@pytest.mark.parametrize("value", [True, False])
def test_a_backed_value_is_returned_as_it_is(value: bool) -> None:
    f = finding("a")
    x = exposure(f)
    back_with_evidence(evaluation(x, internet_reachable=value, **WHO), f, "internet_reachable")
    assert _all(x) == {**NONE, "internet_reachable": value}


@pytest.mark.spec("req-fedramp-20x-vdr-effective-6")
def test_the_finding_must_cite_the_same_evidence() -> None:
    x = exposure(finding("a"))
    e = evaluation(x, likely_exploitable=False, **WHO)
    create_edge(e, evidence("e1"), CITES_FACTOR, {"factor": "likely_exploitable", "basis": "code_not_reachable"})
    assert _all(x)["likely_exploitable"] is None


@pytest.mark.spec("req-fedramp-20x-vdr-effective-6")
def test_the_evidence_must_be_for_that_factor() -> None:
    f = finding("a")
    x = exposure(f)
    back_with_evidence(evaluation(x, likely_exploitable=False, **WHO), f, "internet_reachable")
    assert _all(x)["likely_exploitable"] is None


@pytest.mark.spec("req-fedramp-20x-vdr-effective-6")
@pytest.mark.parametrize("missing", ["evaluator", "evaluated_at"])
def test_an_evaluation_without_a_who_or_a_when_backs_nothing(missing: str) -> None:
    f = finding("a")
    x = exposure(f)
    e = evaluation(x, likely_exploitable=False, **{k: v for k, v in WHO.items() if k != missing})
    back_with_evidence(e, f, "likely_exploitable")
    assert _all(x)["likely_exploitable"] is None


@pytest.mark.spec("req-fedramp-20x-vdr-pain-4")
@pytest.mark.spec("req-fedramp-20x-vdr-method-4")
def test_only_the_asked_scheme_is_read() -> None:
    f = finding("a")
    x = exposure(f)
    # An unregistered scheme accepts a person's evidence (a method plugin installed here may register its own).
    back_with_evidence(evaluation(x, scheme="by-hand", internet_reachable=False, **WHO), f, "internet_reachable")
    assert _all(x)["internet_reachable"] is None  # default scheme max
    assert _all(x, "by-hand")["internet_reachable"] is False


@pytest.mark.spec("req-fedramp-20x-vdr-pain-9")
def test_every_requested_exposure_is_answered_and_the_effective_value_is_none_read_as_the_worst_case() -> None:
    a, b = exposure(finding("a")), exposure(finding("b"))
    got = backed_factors([str(a.pk), str(b.pk)])
    assert set(got) == {str(a.pk), str(b.pk)}
    worst = {"likely_exploitable": True, "internet_reachable": True, "pain": "N5"}
    assert {f: (worst[f] if v is None else v) for f, v in got[str(a.pk)].items()} == worst


@pytest.mark.spec("req-fedramp-20x-vdr-pain-9")
def test_if_two_evaluations_of_one_scheme_disagree_the_worst_case_wins(algo: Any) -> None:
    """Two evaluations of one scheme naming one exposure is a hand-made defect (the key forbids it); if it happens, the
    worse backed value wins: True over False, and the higher PAIN."""
    f = finding("a")
    x = exposure(f)
    y = exposure(f, owner_kind="container", owner_ref="c", container_ref="c")  # only to give the second a key
    for of, value, pain in ((x, False, "N2"), (y, True, "N4")):
        e = evaluation(of, "algo", likely_exploitable=value, pain=pain, **METHOD)
        back_with_input(e, "likely_exploitable")
        back_with_input(e, "pain")
        if of is y:
            create_edge(e, x, EVALUATES)
    assert _all(x, "algo") == {"likely_exploitable": True, "internet_reachable": None, "pain": "N4"}


@pytest.mark.spec("req-fedramp-20x-vdr-pain-9")
def test_no_exposures_is_an_empty_answer() -> None:
    assert backed_factors([]) == {}


@pytest.mark.spec("req-fedramp-20x-vdr-evidence-6")
def test_a_person_cannot_back_pain() -> None:
    """No evidence path exists for PAIN: a value set by a person with only evidence edges reads as unset."""
    f = finding("a")
    x = exposure(f)
    e = evaluation(x, pain="N2", likely_exploitable=False, **WHO)
    back_with_evidence(e, f, "likely_exploitable")
    assert _all(x) == {**NONE, "likely_exploitable": False}


class TestMethodBacking:
    """req-fedramp-20x-vdr-method-3: a registered method backs what it sets with CITES_METHOD_INPUT."""

    @pytest.mark.spec("req-fedramp-20x-vdr-method-3")
    @pytest.mark.spec("req-fedramp-20x-vdr-pain-9")
    def test_a_registered_method_with_an_input_edge_backs_every_factor_it_set(self, algo: Any) -> None:
        x = exposure(finding("a"))
        e = evaluation(x, "algo", likely_exploitable=False, internet_reachable=False, pain="N2", **METHOD)
        for factor in ("likely_exploitable", "internet_reachable", "pain"):
            back_with_input(e, factor)
        assert _all(x, "algo") == {"likely_exploitable": False, "internet_reachable": False, "pain": "N2"}

    @pytest.mark.spec("req-fedramp-20x-vdr-method-3")
    def test_the_value_without_the_edge_is_unset(self, algo: Any) -> None:
        x = exposure(finding("a"))
        e = evaluation(x, "algo", likely_exploitable=False, pain="N2", **METHOD)
        back_with_input(e, "likely_exploitable")  # pain has no edge
        assert _all(x, "algo") == {**NONE, "likely_exploitable": False}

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
        e = evaluation(x, "algo", pain="N2", likely_exploitable=False, **METHOD)
        back_with_input(e, "pain")
        back_with_input(e, "likely_exploitable")
        assert _all(x, "algo") == NONE

    @pytest.mark.spec("req-fedramp-20x-vdr-method-3")
    def test_an_evaluation_made_at_the_opening_instant_counts(self, algo: Any) -> None:
        x = exposure(finding("a"), opened_at=METHOD["evaluated_at"])
        back_with_input(evaluation(x, "algo", pain="N3", **METHOD), "pain")
        assert _all(x, "algo")["pain"] == "N3"

    @pytest.mark.spec("req-fedramp-20x-vdr-effective-6")
    @pytest.mark.spec("req-fedramp-20x-vdr-pain-9")
    def test_person_evidence_on_an_evaluation_made_before_the_exposure_reopened_backs_nothing(self) -> None:
        f = finding("a")
        x = exposure(f, opened_at="2026-11-29T10:00:00+00:00")  # reopened after the person's evaluation of 2026-10-20
        back_with_evidence(evaluation(x, likely_exploitable=False, **WHO), f, "likely_exploitable")
        assert _all(x)["likely_exploitable"] is None

    @pytest.mark.spec("req-fedramp-20x-vdr-effective-6")
    def test_person_evidence_made_at_or_after_opened_at_backs(self) -> None:
        f = finding("a")
        x = exposure(f, opened_at=WHO["evaluated_at"])
        back_with_evidence(evaluation(x, likely_exploitable=False, **WHO), f, "likely_exploitable")
        assert _all(x)["likely_exploitable"] is False

    @pytest.mark.spec("req-fedramp-20x-vdr-method-6")
    def test_a_default_backed_by_the_methods_policy_record_reads_as_backed(self, algo: Any) -> None:
        """A value from the method's documented default cites the method's seeded policy record, and counts."""
        x = exposure(finding("a"))
        policy = evidence("algo-policy-default")  # stands in for the method's seeded policy or calibration record
        back_with_input(evaluation(x, "algo", pain="N5", **METHOD), "pain", target=policy)
        assert _all(x, "algo")["pain"] == "N5"

    @pytest.mark.spec("req-fedramp-20x-vdr-method-7")
    @pytest.mark.spec("req-fedramp-20x-vdr-effective-6")
    def test_evidence_on_a_scheme_registered_without_accepts_evidence_backs_nothing(self, algo: Any) -> None:
        f = finding("a")
        x = exposure(f)
        back_with_evidence(evaluation(x, "algo", likely_exploitable=False, **WHO), f, "likely_exploitable")
        assert _all(x, "algo") == NONE

    @pytest.mark.spec("req-fedramp-20x-vdr-effective-6")
    def test_evidence_on_a_scheme_registered_with_accepts_evidence_backs(self, method_registry: Any) -> None:
        method_registry.register_method(scheme="open", evaluator="open", collector=("t", "o"), accepts_evidence=True, documented_defaults=())
        f = finding("a")
        x = exposure(f)
        back_with_evidence(evaluation(x, "open", likely_exploitable=False, **WHO), f, "likely_exploitable")
        assert _all(x, "open")["likely_exploitable"] is False

    @pytest.mark.spec("req-fedramp-20x-vdr-method-4")
    def test_a_method_backing_is_read_only_under_its_own_scheme(self, algo: Any) -> None:
        x = exposure(finding("a"))
        back_with_input(evaluation(x, "algo", pain="N2", **METHOD), "pain")
        assert _all(x, "max") == NONE


@pytest.fixture
def documented(method_registry: Any) -> Any:
    """A method that documents two defaults."""
    method_registry.register_method(
        scheme="algo",
        evaluator="algo",
        collector=("tests", "algo"),
        accepts_evidence=False,
        documented_defaults=("missing_is_high", "unobserved_is_likely"),
    )
    return method_registry


class TestDocumentedDefaults:
    """req-fedramp-20x-vdr-method-6: a value resting on a documented default is backed by the column, with no edge."""

    @pytest.mark.spec("req-fedramp-20x-vdr-method-6")
    def test_a_declared_default_in_the_column_backs_its_factor(self, documented: Any) -> None:
        x = exposure(finding("a"))
        evaluation(
            x,
            "algo",
            pain="N5",
            likely_exploitable=True,
            method_defaults={"pain": ["missing_is_high"], "likely_exploitable": ["unobserved_is_likely"]},
            **METHOD,
        )
        assert _all(x, "algo") == {**NONE, "pain": "N5", "likely_exploitable": True}

    @pytest.mark.spec("req-fedramp-20x-vdr-method-6")
    def test_an_undeclared_name_backs_nothing(self, documented: Any) -> None:
        x = exposure(finding("a"))
        evaluation(x, "algo", pain="N5", method_defaults={"pain": ["missing_is_high", "invented"]}, **METHOD)
        assert _all(x, "algo") == NONE  # fail closed: one undeclared name and the factor is unbacked

    @pytest.mark.spec("req-fedramp-20x-vdr-method-6")
    def test_a_default_named_for_one_factor_backs_only_that_factor(self, documented: Any) -> None:
        x = exposure(finding("a"))
        evaluation(x, "algo", pain="N5", likely_exploitable=True, method_defaults={"pain": ["missing_is_high"]}, **METHOD)
        assert _all(x, "algo") == {**NONE, "pain": "N5"}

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


class TestOneInputManyFactors:
    @pytest.mark.spec("req-fedramp-20x-vdr-method-2")
    @pytest.mark.spec("req-fedramp-20x-vdr-method-3")
    def test_one_edge_listing_two_factors_backs_both(self, algo: Any) -> None:
        x = exposure(finding("a"))
        back_with_input(evaluation(x, "algo", pain="N3", likely_exploitable=False, **METHOD), ["pain", "likely_exploitable"])
        assert _all(x, "algo") == {**NONE, "pain": "N3", "likely_exploitable": False}

    @pytest.mark.spec("req-fedramp-20x-vdr-method-9")
    def test_a_retired_per_factor_edge_backs_nothing(self, algo: Any) -> None:
        """Negative control on v0.3: this edge backed `pain` then; from v0.4.0 it backs nothing."""
        x = exposure(finding("a"))
        e = evaluation(x, "algo", pain="N3", **METHOD)
        create_edge(e, evidence("old-input"), RETIRED_INPUT, {"factor": "pain"})
        assert _all(x, "algo") == NONE
