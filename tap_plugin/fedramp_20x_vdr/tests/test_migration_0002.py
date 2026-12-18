"""Migration 0002 refuses a database holding old-shape evaluations (`req-fedramp-20x-vdr-evaluation`).

The test database is built from the models, so the migration's first `RunPython` is called directly, with the live app
registry standing in for the migration's historical one (it reads only the table's row count).
"""

from __future__ import annotations

import importlib

import pytest
import tap_plugin.compliance_core.models as compliance  # noqa: F401 - trigger model registration
import tap_plugin.fedramp_20x_vdr.models as vdr  # noqa: F401 - trigger model registration
from django.apps import apps
from django.db import migrations
from tap_plugin.fedramp_20x_vdr.tests.grid import evaluation, exposure, finding

migration = importlib.import_module("tap_plugin.fedramp_20x_vdr.migrations.0002_exposures")

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


@pytest.mark.spec("req-fedramp-20x-vdr-evaluation")
def test_a_database_with_an_evaluation_is_refused_with_the_reload_instruction() -> None:
    evaluation(exposure(finding("a")), "algo")
    with pytest.raises(migration.OldShapeEvaluationsPresent, match=r"Reload the grid") as refused:
        migration.refuse_old_shape_evaluations(apps, None)
    assert "1 vdr_evaluation row" in str(refused.value) and "grid.delete" in str(refused.value)


@pytest.mark.spec("req-fedramp-20x-vdr-evaluation")
def test_an_empty_table_passes_and_changes_nothing() -> None:
    from tap_grid.models import Entity

    exposure(finding("a"))  # exposures and findings are not old-shape evaluations
    before = Entity.objects.count()
    migration.refuse_old_shape_evaluations(apps, None)
    assert Entity.objects.count() == before


def test_the_refusal_runs_before_any_schema_change() -> None:
    first = migration.Migration.operations[0]
    assert isinstance(first, migrations.RunPython) and first.code is migration.refuse_old_shape_evaluations
    assert not any(
        isinstance(op, migrations.RunPython) for op in migration.Migration.operations[1:]
    ), "no other data step: the migration deletes nothing"
