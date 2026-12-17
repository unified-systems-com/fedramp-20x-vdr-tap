"""The method registry and its check (`req-fedramp-20x-vdr-method-7`)."""

from __future__ import annotations

from typing import Any

import pytest
import tap_plugin.compliance_core.models as compliance  # noqa: F401 - trigger model registration
import tap_plugin.fedramp_20x_vdr.models as vdr  # noqa: F401 - trigger model registration
from tap_plugin.fedramp_20x_vdr.methods import MethodRegistrationError
from tap_plugin.fedramp_20x_vdr.tests.grid import back_with_input, evaluation, exposure, finding

METHOD = {"evaluated_at": "2026-11-29T09:00:00+00:00"}


class TestRegistry:
    @pytest.mark.spec("req-fedramp-20x-vdr-method-7")
    def test_a_second_method_for_a_registered_scheme_is_refused(self, method_registry: Any) -> None:
        method_registry.register_method(scheme="algo", evaluator="algo", collector=("algo_plugin", "algo"), documented_defaults=())
        with pytest.raises(MethodRegistrationError, match="already registered"):
            method_registry.register_method(scheme="algo", evaluator="impostor", collector=("other", "algo"), documented_defaults=())
        assert method_registry.registered_method("algo").evaluator == "algo"

    def test_the_identical_registration_again_is_the_same_method(self, method_registry: Any) -> None:
        first = method_registry.register_method(scheme="algo", evaluator="algo", collector=("p", "k"), documented_defaults=())
        assert method_registry.register_method(scheme="algo", evaluator="algo", collector=("p", "k"), documented_defaults=()) == first

    @pytest.mark.parametrize(
        "bad",
        [
            {"scheme": "", "evaluator": "e", "collector": ("p", "k"), "documented_defaults": ()},
            {"scheme": "x" * 65, "evaluator": "e", "collector": ("p", "k"), "documented_defaults": ()},
            {"scheme": "s", "evaluator": "", "collector": ("p", "k"), "documented_defaults": ()},
            {"scheme": "s", "evaluator": "e", "collector": ("p",), "documented_defaults": ()},
            {"scheme": "s", "evaluator": "e", "collector": "p:k", "documented_defaults": ()},
            {"scheme": "s", "evaluator": "e", "collector": ("p", "k"), "documented_defaults": None},
            {"scheme": "s", "evaluator": "e", "collector": ("p", "k"), "documented_defaults": "a"},
            {"scheme": "s", "evaluator": "e", "collector": ("p", "k"), "documented_defaults": ("",)},
            {"scheme": "s", "evaluator": "e", "collector": ("p", "k"), "documented_defaults": ("a", "a")},
        ],
    )
    def test_a_malformed_registration_is_refused(self, method_registry: Any, bad: dict[str, Any]) -> None:
        with pytest.raises(MethodRegistrationError):
            method_registry.register_method(**bad)

    @pytest.mark.spec("req-fedramp-20x-vdr-method-7")
    @pytest.mark.parametrize("accepts", [True, False])
    def test_accepts_evidence_is_no_longer_taken(self, method_registry: Any, accepts: bool) -> None:
        """A person's evidence backs nothing on any scheme (Q202c), so there is nothing for a method to accept."""
        with pytest.raises(TypeError, match="accepts_evidence"):
            method_registry.register_method(  # type: ignore[call-arg]
                scheme="s", evaluator="e", collector=("p", "k"), accepts_evidence=accepts, documented_defaults=()
            )
        assert method_registry.registered_method("s") is None
        assert not hasattr(method_registry, "evidence_accepted")

    @pytest.mark.spec("req-fedramp-20x-vdr-method-6")
    def test_documented_defaults_are_required_never_defaulted(self, method_registry: Any) -> None:
        with pytest.raises(TypeError, match="documented_defaults"):
            method_registry.register_method(scheme="s", evaluator="e", collector=("p", "k"))  # type: ignore[call-arg]
        assert method_registry.registered_method("s") is None

    @pytest.mark.spec("req-fedramp-20x-vdr-method")
    def test_the_plugin_registers_no_method_of_its_own(self) -> None:
        """vdr_max is gone: no scheme is the plugin's, so no scheme is a default (Q198)."""
        from tap_plugin.fedramp_20x_vdr.methods import _REGISTRY

        assert not any(m.collector[0] == "fedramp_20x_vdr" for m in _REGISTRY.values())
        assert "max" not in _REGISTRY


@pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])
class TestCheck:
    @pytest.mark.spec("req-fedramp-20x-vdr-method-7")
    def test_the_check_reports_inputs_on_unregistered_schemes_and_mismatched_evaluators(self, method_registry: Any) -> None:
        method_registry.register_method(scheme="algo", evaluator="algo", collector=("p", "k"), documented_defaults=())
        good = evaluation(exposure(finding("good")), "algo", pain="N2", evaluator="algo", **METHOD)
        stranger = evaluation(exposure(finding("stranger")), "ghost", pain="N2", evaluator="ghost", **METHOD)
        impostor = evaluation(exposure(finding("impostor")), "algo", pain="N2", evaluator="impostor", **METHOD)
        evaluation(exposure(finding("quiet")), "ghost", pain="N2", evaluator="ghost", **METHOD)  # no input edge
        for e in (good, stranger, impostor):
            back_with_input(e, "pain")
        got = {r["evaluation_id"]: r for r in method_registry.method_input_problems()}
        assert set(got) == {str(stranger.pk), str(impostor.pk)}
        assert (got[str(stranger.pk)]["problem"], got[str(stranger.pk)]["registered_evaluator"]) == ("unregistered_scheme", None)
        assert (got[str(impostor.pk)]["problem"], got[str(impostor.pk)]["registered_evaluator"]) == ("evaluator_mismatch", "algo")

    @pytest.mark.spec("req-fedramp-20x-vdr-method-7")
    @pytest.mark.spec("req-fedramp-20x-vdr-method-9")
    def test_the_check_reports_undeclared_defaults_and_retired_edges(self, method_registry: Any) -> None:
        from tap_plugin.fedramp_20x_vdr.tests.grid import RETIRED_INPUT, evidence

        from tap_grid.services import create_edge

        method_registry.register_method(
            scheme="algo", evaluator="algo", collector=("p", "k"), documented_defaults=("known",)
        )
        fine = evaluation(exposure(finding("fine")), "algo", pain="N5", evaluator="algo", method_defaults={"pain": ["known"]}, **METHOD)
        made_up = evaluation(exposure(finding("made_up")), "algo", pain="N5", evaluator="algo", method_defaults={"pain": ["other"]}, **METHOD)
        old = evaluation(exposure(finding("old")), "algo", pain="N2", evaluator="algo", **METHOD)
        create_edge(old, evidence("old"), RETIRED_INPUT, {"factor": "pain"})
        got = {(r["evaluation_id"], r["problem"]) for r in method_registry.method_input_problems()}
        assert got == {(str(made_up.pk), "undeclared_default"), (str(old.pk), "retired_input_edge")}
        assert str(fine.pk) not in {e for e, _ in got}

    @pytest.mark.spec("req-fedramp-20x-vdr-method-7")
    def test_the_check_has_no_evidence_problem(self, method_registry: Any) -> None:
        """`evidence_not_accepted` is gone with CITES_FACTOR_EVIDENCE: the edge type cannot be written, and an evaluation
        a person filled in on a registered scheme, with no method backing, is no problem for the check."""
        import inspect

        from tap_grid.services import create_edge

        method_registry.register_method(scheme="algo", evaluator="algo", collector=("p", "k"), documented_defaults=())
        f = finding("f")
        by_hand = evaluation(exposure(f), "algo", pain="N2", evaluator="a.person", **METHOD)
        with pytest.raises(Exception):  # noqa: B017 - any refusal: the type is not declared
            create_edge(by_hand, f, "CITES_FACTOR_EVIDENCE__fedramp_20x_vdr", {"factor": "likely_exploitable", "basis": "code_not_reachable"})
        assert method_registry.method_input_problems() == []
        assert "evidence_not_accepted" not in inspect.getsource(method_registry)

    @pytest.mark.spec("req-fedramp-20x-vdr-method-7")
    def test_the_check_ships_as_a_registered_search_runner(self, method_registry: Any) -> None:
        from tap_plugin.fedramp_20x_vdr import methods

        from tap_grid.registry import get_search_runner

        runner = get_search_runner("tap_plugin.fedramp_20x_vdr.methods:vdr-method-inputs-check")
        assert runner is methods.vdr_method_inputs_check
        back_with_input(evaluation(exposure(finding("x")), "ghost", pain="N2", evaluator="ghost", **METHOD), "pain")
        result = runner(None, {}, db_alias="default")
        assert [r["problem"] for r in result["rows"]] == ["unregistered_scheme"]
        with pytest.raises(ValueError, match="unknown input"):
            runner(None, {"bogus": 1}, db_alias="default")
