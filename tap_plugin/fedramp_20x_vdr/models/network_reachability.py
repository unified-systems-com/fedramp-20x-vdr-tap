"""Network reachability — one analyzer's conclusion about whether it is reachable from the internet, for one exposure, program, container or host."""

from typing import Any, ClassVar

from django.contrib.postgres.indexes import HashIndex
from django.db import models

from tap_grid.event_time import Moment
from tap_grid.models import BaseModel, Entity, clamp_to_fields, natural_key_index_name

from . import _analysis


class NetworkReachability(BaseModel):
    """Whether the code an exposure is about can be reached from the internet there (FedRAMP VER-EVA-EIR).

    The analyzer is a person (`person:<username>`, their TAP username), a tool, or the plugin's own
    `kev_epss_exploitability` action (`kev_epss`). Each record names exactly one target by one `ANALYZES_*` edge: an
    exposure, a program, a container or a host. One rule resolves every record that covers an exposure
    (`tap_plugin.fedramp_20x_vdr.analysis`), and every method, Search and report reads that one answer. No record
    means "not analyzed", which every reader takes as the worst case (internet-reachable). "Unknown" is never written.

    Spec: specs/spec-fedramp-20x-vdr-v0.md (req-fedramp-20x-vdr-reachability).
    """

    ENTITY_TYPE: ClassVar[str] = "fedramp_20x_vdr__network_reachability"
    NATURAL_KEY: ClassVar[tuple[str, ...]] = _analysis.NATURAL_KEY
    # A conclusion is made once, at the time the analyzer states (Q201c); an exposure-level record lapses when the
    # exposure last reopened after it.
    EVENT_TIME: ClassVar[Moment] = Moment("analyzed_at", "occurred")
    ENTITY_NAME: ClassVar[str] = "Network Reachability"
    ENTITY_DESCRIPTION: ClassVar[str] = (
        "One analyzer's conclusion (a person, a tool or the KEV and EPSS action) about whether it is reachable from the internet, for one "
        "exposure, program, container or host, with the analyzer's basis. No record reads as the worst case."
    )
    ENTITY_ICON: ClassVar[str] = "network-reachability"
    DEFAULT_DIMENSIONS: ClassVar[dict[str, str]] = {"fedramp.rule": "vdr"}

    # A literal, so the static manifest reader can check every type it names (mirrors _analysis.TARGET_EDGES).
    OUTBOUND_EDGES: ClassVar[list[dict[str, Any]]] = [
        {
            "nodes": [{"type": "fedramp_20x_vdr__vdr_exposure"}],
            "edges": [{"type": "ANALYZES_EXPOSURE__fedramp_20x_vdr"}],
        },
        {"nodes": [{"type": "computing_core__program"}], "edges": [{"type": "ANALYZES_PROGRAM__fedramp_20x_vdr"}]},
        # Open target: a container is whatever node runs an image, as for RUNS_IN_CONTAINER.
        {"edges": [{"type": "ANALYZES_CONTAINER__fedramp_20x_vdr"}]},
        {"nodes": [{"type": "computing_core__host"}], "edges": [{"type": "ANALYZES_HOST__fedramp_20x_vdr"}]},
        {
            "nodes": [{"type": "compliance_core__compliance_evidence"}],
            "edges": [{"type": "CITES_ANALYSIS_EVIDENCE__fedramp_20x_vdr"}],
        },
    ]
    INBOUND_EDGES: ClassVar[list[dict[str, Any]]] = []

    FIELD_CRUD_SCHEMA: ClassVar[dict[str, Any]] = _analysis.field_schemas("reachable")
    FIELD_VALIDATION_SCHEMA: ClassVar[dict[str, Any]] = _analysis.validation_schemas(FIELD_CRUD_SCHEMA)
    CREATE_REQUIRED: ClassVar[list[str]] = _analysis.required("reachable")

    analyzer = models.TextField(
        help_text="Who or what concluded it: `person:<username>` for a person, the tool's or action's own name "
        "otherwise (`kev_epss`). Part of the identity.",
    )
    analyzer_key = models.TextField(
        help_text="The analyzer's own identity for this conclusion. Part of the identity.",
    )
    reachable = models.BooleanField(
        help_text="VER-EVA-EIR: the analyzer's conclusion. Required; no record, never a null, means not analyzed.",
    )
    # Required on create (CREATE_REQUIRED); an empty object is still an object, so Django's "blank" refusal is off.
    analysis = models.JSONField(
        blank=True,
        help_text="The analyzer's basis, in its own shape. Unbounded; the resolution never reads it.",
    )
    analyzed_at = models.DateTimeField(
        help_text="When the analyzer concluded it. An exposure-level record lapses when the exposure reopens after it.",
    )

    class Meta(BaseModel.Meta):
        db_table = "fedramp_20x_vdr__network_reachability"
        # The key columns are unbounded, so no btree may index them: a btree entry over about 2,700 bytes is refused.
        # Declaring the natural-key index by its generated name as a hash index (no row-size limit) stops core
        # generating the btree one (tap_grid.models._install_natural_key_index), as compliance_core's rating does.
        # The analyzer gets its own, for the kev_epss action's read of its records.
        indexes = [
            HashIndex(fields=["analyzer_key"], name=natural_key_index_name("fedramp_20x_vdr__network_reachability")),
            HashIndex(fields=["analyzer"], name="fvdr_reach_analyzer"),
        ]

    def get_name(self) -> str:
        # The analyzer is unbounded; the display name is cut to the name column (req-grid-node-display).
        return clamp_to_fields(f"Reachability by {self.analyzer}", (Entity, "name"))

    def __str__(self) -> str:
        return self.get_name()
