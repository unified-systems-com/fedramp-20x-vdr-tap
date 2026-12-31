"""VDR report — the format record of one kept FedRAMP VDR document (req-fedramp-20x-vdr-report).

Spec: specs/spec-fedramp-20x-vdr-v0.md (req-fedramp-20x-vdr-report, -report-action, -period).
"""

from typing import Any, ClassVar

from django.db import models

from tap_cares.runs import RunMinted
from tap_grid.event_time import NO_EVENT_TIME, NoEventTime
from tap_grid.models import BaseModel

from . import _uuid_text

KINDS = ("vdt", "avi", "mrh")
_ID = {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"}


class Fedramp20xVdrReport(RunMinted, BaseModel):
    """One kept VDR document: what the bytes are, for which offering, scheme and period, against which schema.

    Run-minted: it inherits core's `RunMinted`, which supplies `tap_run_id` (a non-null indexed UUID) and adds it to
    the type's schema and required lists, so the stamp is declared nowhere here but the key (req-tap-cares-run-id).
    The action leaves it out of the node it submits and core fills it with the run's id, so a run keeps one report of
    each kind (req-tap-cares-action-writes-1). The plugin has no `run_id` field of its own. The document itself is a
    `tap_file`, joined by `FILE_CONTENTS` from the file to this node (req-tap-files-format-record). Everything the run
    was configured with is copied here, because the configuration can change after the report is kept
    (req-fedramp-20x-vdr-report-2). Kept: no code path in the plugin deletes one (req-fedramp-20x-vdr-report-4).

    The class is not named `VdrReport`: fedramp_20x_ksi has a model of that name, core derives the reverse
    accessor on Entity from the class name (`related_name="%(class)s"`), and Gryphon joins on that accessor, so two
    `VdrReport` classes cannot be installed together (req-fedramp-20x-vdr-report-6).
    """

    ENTITY_TYPE: ClassVar[str] = "fedramp_20x_vdr__vdr_report"
    NATURAL_KEY: ClassVar[tuple[str, ...]] = ("tap_run_id", "kind")
    # A report states facts about a period; when it was made is `generated_at`, a field of its own.
    EVENT_TIME: ClassVar[NoEventTime] = NO_EVENT_TIME
    ENTITY_NAME: ClassVar[str] = "VDR Report"
    ENTITY_DESCRIPTION: ClassVar[str] = (
        "One kept FedRAMP 20x VDR document (Vulnerability Detail Report, Accepted Vulnerability Info or Historical "
        "VER Activity): the format record of its file, with the offering, scheme, period and schema it was built for."
    )
    DEFAULT_DIMENSIONS: ClassVar[dict[str, str]] = {"fedramp.rule": "vdr"}

    OUTBOUND_EDGES: ClassVar[list[dict[str, Any]]] = []
    # The document's file reaches this node by tap_files' FILE_CONTENTS, which the plugin validator does not list as
    # a core edge type, so it is not declared here; the report action writes it (req-tap-files-format-record).
    INBOUND_EDGES: ClassVar[list[dict[str, Any]]] = [
        {
            "nodes": [{"type": "fedramp_20x_vdr__vdr_report_chain"}],
            "edges": [{"type": "HEADS_VDR_REPORT__fedramp_20x_vdr"}],
        },
    ]

    FIELD_CRUD_SCHEMA: ClassVar[dict[str, Any]] = {
        "kind": {"type": "string", "enum": list(KINDS)},
        "generated_at": {"type": "string", "format": "date-time"},
        "period_from": {"type": "string", "format": "date-time"},
        "period_to": {"type": "string", "format": "date-time"},
        "schema_id": {"type": "string", "minLength": 1},
        "schema_version": {"type": "string", "minLength": 1},
        "fedramp_id": _ID,
        "certification_package_overview_uri": {"type": "string", "minLength": 1},
        "fedramp_class": {"type": "string", "minLength": 1, "maxLength": 3},
        "scheme": _ID,
        "reporting_start": {"type": "string", "format": "date-time"},
        "run_configuration_id": {"type": "string", "format": "uuid"},
        "run_configuration_version": {"type": "integer", "minimum": 1},
        "record_count": {"type": "integer", "minimum": 0},
    }
    # run_configuration_id is a UUIDField: validated as its text (WORKAROUND(unified-systems-com/tap#1889)). The stamp,
    # `tap_run_id`, is core's field and is not listed here.
    FIELD_VALIDATION_SCHEMA: ClassVar[dict[str, Any]] = _uuid_text.validations(
        FIELD_CRUD_SCHEMA, ["run_configuration_id"]
    )
    CREATE_REQUIRED: ClassVar[list[str]] = [
        "kind", "generated_at", "period_from", "period_to", "schema_id", "schema_version", "fedramp_id",
        "certification_package_overview_uri", "fedramp_class", "scheme", "reporting_start", "run_configuration_id",
        "run_configuration_version", "record_count",
    ]  # fmt: skip
    REPLACE_REQUIRED: ClassVar[list[str]] = CREATE_REQUIRED

    kind = models.CharField(max_length=3)
    generated_at = models.DateTimeField()
    period_from = models.DateTimeField()
    period_to = models.DateTimeField()
    schema_id = models.TextField()
    schema_version = models.CharField(max_length=32)
    fedramp_id = models.CharField(max_length=64, db_index=True)
    certification_package_overview_uri = models.TextField()
    fedramp_class = models.CharField(max_length=3)
    scheme = models.CharField(max_length=64, db_index=True)
    reporting_start = models.DateTimeField()
    run_configuration_id = models.UUIDField()
    run_configuration_version = models.PositiveIntegerField()
    record_count = models.PositiveIntegerField()

    def validate_run_configuration_id(self) -> None:
        _uuid_text.check(self.run_configuration_id, self.FIELD_CRUD_SCHEMA["run_configuration_id"], "run_configuration_id")

    class Meta(BaseModel.Meta):
        db_table = "fedramp_20x_vdr__vdr_report"

    def get_name(self) -> str:
        return f"{self.fedramp_id} {self.scheme} {self.kind} {self.generated_at:%Y-%m-%dT%H:%M:%SZ}"
