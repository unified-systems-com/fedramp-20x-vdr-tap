"""An evaluation carries a scheme (`req-fedramp-20x-vdr-evaluation-1`, `-7`).

Several methods can evaluate one exposure, each under its own scheme. The scheme is a column in the natural key; the
`vdr.scheme` dimension is a copy.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
import tap_plugin.compliance_core.models as compliance  # noqa: F401 - trigger model registration
import tap_plugin.fedramp_20x_vdr.models as vdr  # noqa: F401 - trigger model registration

from tap_grid.grift import grift_import
from tap_grid.grift.upgrade import build_header
from tap_grid.models import Entity
from tap_grid.registry import get_model_class
from tap_grid.services import create_node

EVALUATION = "fedramp_20x_vdr__vdr_evaluation"
KEY = {"component_ref": "", "owner_kind": "none", "owner_ref": "", "container_ref": ""}

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


def _entity(pk: Any) -> Entity:
    return Entity.objects.get(pk=pk)


def _evaluation(key: str, scheme: str, **extra: Any) -> Entity:
    made = create_node(EVALUATION, {"finding_source": "github_core", "finding_source_key": key, **KEY, "scheme": scheme, **extra})
    assert made.success, made.errors
    return _entity(made.entity_id)


def _all() -> list[Any]:
    return list(get_model_class(EVALUATION).objects.live().order_by("finding_source_key", "scheme"))


class TestKey:
    @pytest.mark.spec("req-fedramp-20x-vdr-evaluation-1")
    def test_the_key_is_the_exposure_and_the_scheme(self) -> None:
        assert get_model_class(EVALUATION).NATURAL_KEY == (
            "finding_source", "finding_source_key", "component_ref", "owner_kind", "owner_ref", "container_ref", "scheme",
        )  # fmt: skip
        assert get_model_class(EVALUATION).NATURAL_KEY[:-1] == get_model_class("fedramp_20x_vdr__vdr_exposure").NATURAL_KEY

    @pytest.mark.spec("req-fedramp-20x-vdr-evaluation-1")
    def test_one_exposure_can_carry_one_evaluation_per_scheme(self) -> None:
        _evaluation("f1", "coalfire")
        _evaluation("f1", "stackarmor")
        assert [(e.finding_source_key, e.scheme) for e in _all()] == [("f1", "coalfire"), ("f1", "stackarmor")]

    @pytest.mark.spec("req-fedramp-20x-vdr-evaluation-1")
    def test_the_same_scheme_twice_is_one_node(self) -> None:
        def doc(rationale: str) -> dict[str, Any]:
            document: dict[str, Any] = {
                "_reserved": {},
                "batches": [
                    {
                        "batch_entity": {"entity_id": str(uuid.uuid4()), "entity_type": "batch", "name": "k", "dimensions": {}},
                        "batch_node": {"name": "k", "description": "", "description_json": None, "source": "test", "metadata": {}},
                        "nodes": [
                            {
                                "entity": {"ref": "e", "entity_type": EVALUATION, "name": "VDR f1", "dimensions": {}},
                                "node": {"finding_source": "github_core", "finding_source_key": "f1", **KEY, "scheme": "algo", "rationale": rationale},
                            }
                        ],
                        "edges": [],
                    }
                ],
            }
            document["metadata"] = build_header(document)
            return document

        for rationale in ("first", "second"):
            result = grift_import(doc(rationale))
            assert result.success, result.errors
        assert len(_all()) == 1 and _all()[0].rationale == "second"

    @pytest.mark.spec("req-fedramp-20x-vdr-evaluation-7")
    @pytest.mark.parametrize("bad", [None, "", "x" * 65, 7, ["algo"]])
    def test_scheme_is_required_free_text_of_one_to_sixty_four_characters(self, bad: Any) -> None:
        made = create_node(EVALUATION, {"finding_source": "github_core", "finding_source_key": "f1", **KEY, "scheme": bad})
        assert not made.success

    @pytest.mark.spec("req-fedramp-20x-vdr-evaluation-7")
    def test_a_write_without_a_scheme_is_refused(self) -> None:
        assert not create_node(EVALUATION, {"finding_source": "github_core", "finding_source_key": "f1", **KEY}).success

    @pytest.mark.spec("req-fedramp-20x-vdr-evaluation-7")
    @pytest.mark.parametrize("scheme", ["algo", "StackArmor v2", "a" * 64, "ünï-schème"])
    def test_any_name_is_accepted(self, scheme: str) -> None:
        assert create_node(EVALUATION, {"finding_source": "github_core", "finding_source_key": "f1", **KEY, "scheme": scheme}).success
