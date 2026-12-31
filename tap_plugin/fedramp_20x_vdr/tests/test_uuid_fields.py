"""A stored UUIDField is re-validated as its text (WORKAROUND(unified-systems-com/tap#1889)).

Found by the coalfire-method session: a service patch of an evaluation that carries `run_configuration_id` was refused,
because core re-validated the loaded `uuid.UUID` against the field's string schema.
"""

from __future__ import annotations

import uuid

import pytest
import tap_plugin.compliance_core.models as compliance  # noqa: F401 - trigger model registration
import tap_plugin.fedramp_20x_vdr.models as vdr
from django.core.exceptions import ValidationError
from tap_plugin.fedramp_20x_vdr.tests.grid import evaluation, exposure, finding

from tap_grid.services import patch_node

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


@pytest.mark.spec("req-fedramp-20x-vdr-method-8")
def test_a_method_written_evaluation_can_be_patched() -> None:
    x = exposure(finding("k1"))
    e = evaluation(x, "algo", run_configuration_id=str(uuid.uuid4()), run_configuration_version=1, rationale="first")
    result = patch_node(e.pk, {"rationale": "second"})
    assert result.success, result.errors
    assert vdr.VdrEvaluation.objects.get(entity=e).rationale == "second"


@pytest.mark.spec("req-fedramp-20x-vdr-method-8")
def test_a_wrong_run_configuration_id_is_still_refused() -> None:
    row = vdr.VdrEvaluation(run_configuration_id=5)  # type: ignore[misc]
    with pytest.raises(ValidationError) as err:
        row.validate_run_configuration_id()
    assert "run_configuration_id" in err.value.message_dict


@pytest.mark.spec("req-fedramp-20x-vdr-report-2")
def test_a_report_s_stored_uuids_validate_as_text() -> None:
    # The stamp, `tap_run_id`, is core's field (req-tap-cares-run-id): the plugin validates only its own UUID.
    row = vdr.Fedramp20xVdrReport(tap_run_id=uuid.uuid4(), run_configuration_id=uuid.uuid4())
    row.validate_run_configuration_id()
    assert set(vdr.Fedramp20xVdrReport.FIELD_VALIDATION_SCHEMA["run_configuration_id"]) == {"validation"}
    assert not hasattr(row, "validate_run_id")
