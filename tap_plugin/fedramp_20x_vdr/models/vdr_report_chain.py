"""VDR report chain — the guard on one offering's run of periods (req-fedramp-20x-vdr-period).

Spec: specs/spec-fedramp-20x-vdr-v0.md (req-fedramp-20x-vdr-period).
"""

from typing import Any, ClassVar

from django.db import models

from tap_grid.event_time import NO_EVENT_TIME, NoEventTime
from tap_grid.models import BaseModel

CHAINED_KINDS = ("vdt", "avi")
_ID = {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"}


class VdrReportChain(BaseModel):
    """The guard on the periods of one FedRAMP ID, scheme and kind (`vdt` or `avi`).

    A guard and nothing else: no period is ever read from it. A run claims it (writing `last_claim_run_id`), reads
    its version, reads the kept reports, and advances it in its report batch (writing `last_advance_run_id` and
    moving `HEADS_VDR_REPORT`) conditional on that version. Both writes put a value no other run writes, so every
    claim and every advance bumps the version, and of runs that read one version at most one advance commits.
    Persistent: it carries no `run_id`, and it belongs to the offering, not to a configuration (Q168a, Q168b).
    """

    ENTITY_TYPE: ClassVar[str] = "fedramp_20x_vdr__vdr_report_chain"
    NATURAL_KEY: ClassVar[tuple[str, ...]] = ("fedramp_id", "scheme", "kind")
    EVENT_TIME: ClassVar[NoEventTime] = NO_EVENT_TIME
    ENTITY_NAME: ClassVar[str] = "VDR Report Chain"
    ENTITY_DESCRIPTION: ClassVar[str] = (
        "The guard on one offering's chain of VDR report periods for one scheme and kind: the run that last claimed "
        "it and the run that last advanced it, and an edge to the report that heads it."
    )
    DEFAULT_DIMENSIONS: ClassVar[dict[str, str]] = {"fedramp.rule": "vdr"}

    OUTBOUND_EDGES: ClassVar[list[dict[str, Any]]] = [
        {"nodes": [{"type": "fedramp_20x_vdr__vdr_report"}], "edges": [{"type": "HEADS_VDR_REPORT__fedramp_20x_vdr"}]},
    ]
    INBOUND_EDGES: ClassVar[list[dict[str, Any]]] = []

    FIELD_CRUD_SCHEMA: ClassVar[dict[str, Any]] = {
        "fedramp_id": _ID,
        "scheme": _ID,
        "kind": {"type": "string", "enum": list(CHAINED_KINDS)},
        "last_claim_run_id": {"type": ["string", "null"], "format": "uuid"},
        "last_advance_run_id": {"type": ["string", "null"], "format": "uuid"},
    }
    FIELD_VALIDATION_SCHEMA: ClassVar[dict[str, Any]] = {
        name: {"validation": "jsonschema", "schema": schema} for name, schema in FIELD_CRUD_SCHEMA.items()
    }
    CREATE_REQUIRED: ClassVar[list[str]] = ["fedramp_id", "scheme", "kind"]

    fedramp_id = models.CharField(max_length=64, db_index=True)
    scheme = models.CharField(max_length=64)
    kind = models.CharField(max_length=3)
    # Null until a run claims or advances it (unobserved, not "").
    # Text, not UUIDField: a replace re-validates the stored row against the string schema.
    last_claim_run_id = models.CharField(max_length=36, null=True, blank=True)  # noqa: DJ001 - null is unobserved
    last_advance_run_id = models.CharField(max_length=36, null=True, blank=True)  # noqa: DJ001 - null is unobserved

    class Meta(BaseModel.Meta):
        db_table = "fedramp_20x_vdr__vdr_report_chain"

    def get_name(self) -> str:
        return f"{self.fedramp_id} {self.scheme} {self.kind} chain"
