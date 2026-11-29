"""Each collector's one not-configurable run configuration (req-tap-cares-runconfig-not-configurable-1).

The playground's schedules target these by id (req-tap-cares-runconfig-selection-1), so the ids are
pinned here as well as there.
"""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1]
EXPECTED = {
    "fedramp_20x_vdr:vdr_max": "01a222e8-7608-72a1-98b1-9ce12412daaf",
    "fedramp_20x_vdr:coverage_snapshot": "01a222e8-7608-72a1-98b1-9ce290fb5872",
    "fedramp_20x_vdr:vdr_exposures": "01a2282e-be66-76e7-a86e-938abc79e0cb",
}


def test_the_seed_gives_each_collector_one_not_configurable_configuration() -> None:
    (batch,) = json.loads((PACKAGE / "grift" / "run-configuration.grift.json").read_text())["batches"]
    nodes = {n["entity"]["entity_id"]: n["node"] for n in batch["nodes"]}
    configures = {e["edge"]["to_key"]["key"]["collector_registry"]: e["edge"]["from_entity_id"] for e in batch["edges"]}
    assert configures == EXPECTED
    for node in nodes.values():
        assert (node["configurability"], node["settings"], node["seeded_by"]) == (
            "not_configurable",
            {},
            "plugin:fedramp_20x_vdr",
        )
        assert "secret_ref" not in node


def test_the_seed_is_registered() -> None:
    manifest = tomllib.loads((PACKAGE / "tap-plugin.toml").read_text())
    assert manifest["grift"]["run_configuration"] == "grift/run-configuration.grift.json"


def test_every_collector_declares_not_configurable() -> None:
    from tap_cares import NOT_CONFIGURABLE
    from tap_plugin.fedramp_20x_vdr.collectors.coverage_snapshot.collector import CoverageSnapshotCollector
    from tap_plugin.fedramp_20x_vdr.collectors.vdr_exposures.collector import VdrExposuresCollector
    from tap_plugin.fedramp_20x_vdr.collectors.vdr_max.collector import VdrMaxCollector

    for cls in (VdrMaxCollector, CoverageSnapshotCollector, VdrExposuresCollector):
        assert cls.RUN_CONFIGURATION is NOT_CONFIGURABLE
