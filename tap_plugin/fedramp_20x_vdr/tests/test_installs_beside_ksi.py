"""fedramp_20x_vdr's report model installs beside fedramp_20x_ksi (req-fedramp-20x-vdr-report-6).

Core names a model's reverse accessor on Entity after its class (`related_name="%(class)s"`), and Gryphon joins on
that accessor (tap_grid/gryphon/executor.py `_node_label_to_related`). fedramp_20x_ksi has a `VdrReport`, so a
`VdrReport` here failed Django's system check (fields.E304/E305) wherever both plugins were installed.
"""

from __future__ import annotations

import pytest
import tap_plugin.fedramp_20x_vdr.models as vdr

from tap_grid.gryphon.executor import _node_label_to_related
from tap_grid.models import Entity

ACCESSOR_KSI_TAKES = "vdrreport"


@pytest.mark.spec("req-fedramp-20x-vdr-report-6")
def test_the_report_s_accessor_on_entity_is_not_the_one_ksi_takes() -> None:
    field = vdr.Fedramp20xVdrReport._meta.get_field("entity")
    assert field.remote_field.get_accessor_name() == "fedramp20xvdrreport"
    assert field.related_query_name() == "fedramp20xvdrreport"
    assert ACCESSOR_KSI_TAKES not in {f.get_accessor_name() for f in Entity._meta.related_objects if f.related_model._meta.app_label == "fedramp_20x_vdr"}


@pytest.mark.spec("req-fedramp-20x-vdr-report-6")
def test_gryphon_joins_the_report_on_its_own_accessor() -> None:
    field = vdr.Fedramp20xVdrReport._meta.get_field("entity")
    assert _node_label_to_related(vdr.Fedramp20xVdrReport.ENTITY_TYPE) == field.related_query_name()


@pytest.mark.spec("req-fedramp-20x-vdr-report-6")
def test_the_system_check_finds_no_clash_on_the_report() -> None:
    assert vdr.Fedramp20xVdrReport.check() == []
