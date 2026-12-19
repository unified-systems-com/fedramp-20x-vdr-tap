"""VDR exposure — one finding on one component, running in one container under one owner."""

from typing import Any, ClassVar

from django.db import models

from tap_grid.event_time import NO_EVENT_TIME, NoEventTime
from tap_grid.models import BaseModel

#: The owner kinds of a reach row (`req-fedramp-20x-vdr-reach`).
OWNER_KINDS: tuple[str, ...] = ("program", "container", "host", "none")
#: `open` while the reach holds the row, `closed` after it stops (`req-fedramp-20x-vdr-exposure-5`).
STATUSES: tuple[str, ...] = ("open", "closed")

#: A node reference column: the canonical JSON of the referenced node's type and natural key
#: (`tap_plugin.fedramp_20x_vdr.exposures.node_ref`), or "" (observed-empty) when there is none.
_REF: dict[str, Any] = {"type": "string", "maxLength": 1024}


class VdrExposure(BaseModel):
    """What a VDR evaluation is about: one vulnerability finding on one component in one container under one owner.

    It is the reach row (`req-fedramp-20x-vdr-reach`) kept as a node, so every method evaluates the same set and two
    methods' results meet on the same node. It is an environment fact, not a judgement: the exposure collector
    (`vdr_exposures`) is its only writer, and no method writes it.

    The component, owner and container are named by *node reference*, never by an entity id, so the same nodes give
    the same key on every grid. A node whose type declares no natural key cannot be referenced; the row degrades
    (that reference is "", an unreferenceable owner or container makes it `owner_kind` `none`) and stays visible.

    A **source exposure** (`req-fedramp-20x-vdr-exposure-7`, George Q197, 2026-12-17) counts one vulnerability once per
    source package on its runner: `finding_source_key` holds the vulnerability's `vuln_id` instead of one finding's
    `source_key`, and `component_ref` the source's `computing_core__package_stream` reference instead of one binary's. It
    has an `EXPOSES_COMPLIANCE_FINDING` edge to each finding and an `AFFECTS_COMPONENT` edge to each binary it covers.
    The columns' help texts describe the common case and are left as they are, so the model needs no migration.

    Spec: specs/spec-fedramp-20x-vdr-v0.md (req-fedramp-20x-vdr-exposure).
    """

    ENTITY_TYPE: ClassVar[str] = "fedramp_20x_vdr__vdr_exposure"
    # req-fedramp-20x-vdr-exposure-2: the finding's own key, then the references of what the reach row names.
    NATURAL_KEY: ClassVar[tuple[str, ...]] = (
        "finding_source",
        "finding_source_key",
        "component_ref",
        "owner_kind",
        "owner_ref",
        "container_ref",
    )
    # An environment fact the collector keeps equal to the reach; it records no moment of its own.
    EVENT_TIME: ClassVar[NoEventTime] = NO_EVENT_TIME
    ENTITY_NAME: ClassVar[str] = "VDR Exposure"
    ENTITY_DESCRIPTION: ClassVar[str] = (
        "One vulnerability finding on one component, running in one container under one owner: the unit every "
        "VDR evaluation method evaluates. Open while the finding's reach holds it, closed after."
    )
    ENTITY_ICON: ClassVar[str] = "vdr-exposure"
    DEFAULT_DIMENSIONS: ClassVar[dict[str, str]] = {"fedramp.rule": "vdr"}

    # req-fedramp-20x-vdr-exposure-3. The component and the container are open targets: a component is a package or a
    # library, and a container is whatever node runs an image.
    OUTBOUND_EDGES: ClassVar[list[dict[str, Any]]] = [
        {
            "nodes": [{"type": "compliance_core__compliance_finding"}],
            "edges": [{"type": "EXPOSES_COMPLIANCE_FINDING__fedramp_20x_vdr"}],
        },
        {"edges": [{"type": "AFFECTS_COMPONENT__fedramp_20x_vdr"}]},
        {"edges": [{"type": "RUNS_IN_CONTAINER__fedramp_20x_vdr"}]},
        {
            "nodes": [{"type": "computing_core__program"}],
            "edges": [{"type": "OWNED_BY_PROGRAM__fedramp_20x_vdr"}],
        },
        {
            "nodes": [{"type": "computing_core__host"}],
            "edges": [{"type": "OWNED_BY_HOST__fedramp_20x_vdr"}],
        },
        # req-fedramp-20x-vdr-supersession: a reference to each exposure that replaced this one. Not containment.
        {
            "nodes": [{"type": "fedramp_20x_vdr__vdr_exposure"}],
            "edges": [{"type": "SUPERSEDED_BY_EXPOSURE__fedramp_20x_vdr"}],
        },
    ]
    INBOUND_EDGES: ClassVar[list[dict[str, Any]]] = [
        {
            "nodes": [{"type": "fedramp_20x_vdr__vdr_exposure"}],
            "edges": [{"type": "SUPERSEDED_BY_EXPOSURE__fedramp_20x_vdr"}],
        },
        {
            "nodes": [{"type": "fedramp_20x_vdr__vdr_evaluation"}],
            "edges": [{"type": "EVALUATES_EXPOSURE__fedramp_20x_vdr"}],
        },
        {
            "nodes": [
                {"type": "fedramp_20x_vdr__network_reachability"},
                {"type": "fedramp_20x_vdr__likely_exploitability"},
            ],
            "edges": [{"type": "ANALYZES_EXPOSURE__fedramp_20x_vdr"}],
        },
    ]

    FIELD_CRUD_SCHEMA: ClassVar[dict[str, Any]] = {
        "finding_source": {"type": "string", "minLength": 1, "maxLength": 64},
        "finding_source_key": {"type": "string", "minLength": 1, "maxLength": 512},
        "component_ref": _REF,
        "owner_kind": {"type": "string", "enum": list(OWNER_KINDS)},
        "owner_ref": _REF,
        "container_ref": _REF,
        "status": {"type": "string", "enum": list(STATUSES)},
        "name": {"type": "string", "maxLength": 1024},
        "opened_at": {"type": "string", "format": "date-time"},
    }
    FIELD_VALIDATION_SCHEMA: ClassVar[dict[str, Any]] = {
        name: {"validation": "jsonschema", "schema": schema} for name, schema in FIELD_CRUD_SCHEMA.items()
    }
    CREATE_REQUIRED: ClassVar[list[str]] = [
        "finding_source",
        "finding_source_key",
        "component_ref",
        "owner_kind",
        "owner_ref",
        "container_ref",
        "status",
        "opened_at",
    ]

    finding_source = models.CharField(
        max_length=64, blank=True, default="", help_text="The `source` of the finding exposed, verbatim."
    )
    finding_source_key = models.CharField(
        max_length=512,
        blank=True,
        default="",
        db_index=True,
        help_text="The `source_key` of the finding exposed, verbatim.",
    )
    component_ref = models.CharField(
        max_length=1024,
        blank=True,
        default="",
        help_text="The component (package or library) the finding is on, as a node reference; empty when none.",
    )
    owner_kind = models.CharField(
        max_length=16, blank=True, default="", help_text="`program`, `container`, `host` or `none`, from the reach row."
    )
    owner_ref = models.CharField(
        max_length=1024,
        blank=True,
        default="",
        help_text="The owner (the program, or the container) as a node reference; empty for `none`.",
    )
    container_ref = models.CharField(
        max_length=1024,
        blank=True,
        default="",
        help_text="The container as a node reference, carried for a program owner too; empty when none.",
    )
    status = models.CharField(
        max_length=8,
        blank=True,
        default="open",
        db_index=True,
        help_text="`open` while the reach holds the row, `closed` after it stops. Closed reads as remediated.",  # unless superseded (req-fedramp-20x-vdr-supersession); the text is left so the model needs no migration
    )

    opened_at = models.DateTimeField(
        help_text="When the exposure was minted or last reopened, set by the exposure collector. A method's "
        "evaluation counts only if made at or after it (req-fedramp-20x-vdr-method-3).",
    )
    # Not identity. The display name the spec states (the finding's `source_key`, then " on " and the container's
    # name, or the owner's name when there is no container) needs names the references do not carry, so the writer
    # stores it; the spine's name is projected from it (req-grid-node-display).
    name = models.CharField(
        max_length=1024,
        blank=True,
        default="",
        help_text="Display name, written by the exposure collector: the finding's key on the container (or owner).",
    )

    class Meta(BaseModel.Meta):
        db_table = "fedramp_20x_vdr__vdr_exposure"

    def get_name(self) -> str:
        return self.name or self.finding_source_key

    def __str__(self) -> str:
        return self.get_name()
