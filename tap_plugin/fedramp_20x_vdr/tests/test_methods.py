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
        method_registry.register_method(scheme="algo", evaluator="algo", collector=("algo_plugin", "algo"))
        with pytest.raises(MethodRegistrationError, match="already registered"):
            method_registry.register_method(scheme="algo", evaluator="impostor", collector=("other", "algo"))
        assert method_registry.registered_method("algo").evaluator == "algo"

    def test_the_identical_registration_again_is_the_same_method(self, method_registry: Any) -> None:
        first = method_registry.register_method(scheme="algo", evaluator="algo", collector=("p", "k"))
        assert method_registry.register_method(scheme="algo", evaluator="algo", collector=("p", "k")) == first

    @pytest.mark.parametrize(
        "bad",
        [
            {"scheme": "", "evaluator": "e", "collector": ("p", "k")},
            {"scheme": "x" * 65, "evaluator": "e", "collector": ("p", "k")},
            {"scheme": "s", "evaluator": "", "collector": ("p", "k")},
            {"scheme": "s", "evaluator": "e", "collector": ("p",)},
            {"scheme": "s", "evaluator": "e", "collector": "p:k"},
        ],
    )
    def test_a_malformed_registration_is_refused(self, method_registry: Any, bad: dict[str, Any]) -> None:
        with pytest.raises(MethodRegistrationError):
            method_registry.register_method(**bad)

    @pytest.mark.spec("req-fedramp-20x-vdr-method")
    def test_vdr_max_registers_max_at_ready(self) -> None:
        from tap_plugin.fedramp_20x_vdr.methods import registered_method

        method = registered_method("max")
        assert method is not None and method.collector == ("fedramp_20x_vdr", "vdr_max")


@pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])
class TestCheck:
    @pytest.mark.spec("req-fedramp-20x-vdr-method-7")
    def test_the_check_reports_inputs_on_unregistered_schemes_and_mismatched_evaluators(self, method_registry: Any) -> None:
        method_registry.register_method(scheme="algo", evaluator="algo", collector=("p", "k"))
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
