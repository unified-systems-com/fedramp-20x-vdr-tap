"""VDR evaluation — one method's FedRAMP evaluation of one exposure: likely exploitable, internet-reachable, PAIN."""

from typing import Any, ClassVar

from django.db import models

from tap_grid.event_time import Moment
from tap_grid.models import BaseModel

from . import _uuid_text

_NULLABLE_STRING: dict[str, Any] = {"type": ["string", "null"]}
_NULLABLE_BOOL: dict[str, Any] = {"type": ["boolean", "null"]}


class VdrEvaluation(BaseModel):
    """One method's evaluation of one exposure under FedRAMP's Vulnerability Detection and Response rules.

    The evaluation answers three questions FedRAMP asks of every detected vulnerability: is it a
    likely exploitable vulnerability (VER-EVA-ELX), is it internet-reachable (VER-EVA-EIR), and
    what is the potential agency impact (VER-EVA-EPA, rated N0 to N5). It is a node of its own,
    not fields on the exposure, because it is a judgement made by a party at a time with a
    rationale and backing, and several methods judge one exposure (one evaluation per scheme).

    Every factor is `null` until observed, and `null` is the worst case: every shipped Search
    reads an unset factor as likely exploitable, internet-reachable, N5, and counts a set factor
    only when it is backed: by a person's evidence (`CITES_FACTOR_EVIDENCE`, never for `pain`) or by
    a registered method, through its inputs (`CITES_INPUT`) or the documented defaults it names in
    `method_defaults`. The stored fields are raw inputs, never
    answers. A `pain` is accepted (`req-fedramp-20x-vdr-evaluation-6`) and counts only when a method
    backs it (`req-fedramp-20x-vdr-method-3`).

    Spec: specs/spec-fedramp-20x-vdr-v0.md (req-fedramp-20x-vdr-evaluation).
    """

    ENTITY_TYPE: ClassVar[str] = "fedramp_20x_vdr__vdr_evaluation"
    # The exposure evaluated, by the exposure's own key copied verbatim, so the evaluation is
    # found again on any grid the exposure is, plus the scheme that made the evaluation, so
    # several methods can evaluate one exposure and be compared (req-fedramp-20x-vdr-evaluation-1).
    # The scheme is a COLUMN because a dimension cannot be part of an identity; the dimension
    # `vdr.scheme` is a copy stamped for display and filtering. A check reports an evaluation
    # whose key fields and the exposure it EVALUATES disagree (req-fedramp-20x-vdr-evaluation-4);
    # an edge cannot be validated against a node's fields when the node is written.
    NATURAL_KEY: ClassVar[tuple[str, ...]] = (
        "finding_source",
        "finding_source_key",
        "component_ref",
        "owner_kind",
        "owner_ref",
        "container_ref",
        "scheme",
    )
    # An evaluation is a judgement made once, at the time the evaluator states (spec: "When the
    # evaluation was made"); a zoned DateTimeField, null until someone evaluates.
    EVENT_TIME: ClassVar[Moment] = Moment("evaluated_at", "occurred")
    ENTITY_NAME: ClassVar[str] = "VDR Evaluation"
    ENTITY_DESCRIPTION: ClassVar[str] = (
        "One method's FedRAMP Vulnerability Detection and Response evaluation of one exposure: likely "
        "exploitable, internet-reachable and potential agency impact. Unset or unbacked factors read as the worst case."
    )
    ENTITY_ICON: ClassVar[str] = "vdr-evaluation"
    DEFAULT_DIMENSIONS: ClassVar[dict[str, str]] = {"fedramp.rule": "vdr"}

    OUTBOUND_EDGES: ClassVar[list[dict[str, Any]]] = [
        {
            "nodes": [{"type": "fedramp_20x_vdr__vdr_exposure"}],
            "edges": [{"type": "EVALUATES_EXPOSURE__fedramp_20x_vdr"}],
        },
        {
            "nodes": [{"type": "compliance_core__compliance_evidence"}],
            "edges": [{"type": "CITES_FACTOR_EVIDENCE__fedramp_20x_vdr"}],
        },
        # Open target: what a method computed its factors from (req-fedramp-20x-vdr-method).
        {"edges": [{"type": "CITES_INPUT__fedramp_20x_vdr"}]},
        # Retired in v0.4.0 (req-fedramp-20x-vdr-method-9): kept declared so rows written before it can be deleted.
        {"edges": [{"type": "CITES_METHOD_INPUT__fedramp_20x_vdr"}]},
    ]
    INBOUND_EDGES: ClassVar[list[dict[str, Any]]] = []

    FIELD_CRUD_SCHEMA: ClassVar[dict[str, Any]] = {
        "finding_source": {"type": "string", "minLength": 1, "maxLength": 64},
        "finding_source_key": {"type": "string", "minLength": 1, "maxLength": 512},
        "component_ref": {"type": "string", "maxLength": 1024},
        "owner_kind": {"type": "string", "enum": ["program", "container", "host", "none"]},
        "owner_ref": {"type": "string", "maxLength": 1024},
        "container_ref": {"type": "string", "maxLength": 1024},
        "scheme": {"type": "string", "minLength": 1, "maxLength": 64},
        "likely_exploitable": _NULLABLE_BOOL,
        "internet_reachable": _NULLABLE_BOOL,
        # Accepted (req-fedramp-20x-vdr-evaluation-6); it counts only when a method backs it
        # (req-fedramp-20x-vdr-method-3). A person cannot back PAIN until it has a basis list (-evidence-6).
        "pain": {"type": ["string", "null"], "enum": ["N0", "N1", "N2", "N3", "N4", "N5", None]},
        "evaluator": {"type": ["string", "null"], "maxLength": 255},
        "evaluated_at": {"type": ["string", "null"], "format": "date-time"},
        "rationale": _NULLABLE_STRING,
        # Which of its documented defaults the method's value rests on, per factor (req-fedramp-20x-vdr-method-6):
        # `{factor: [name, ...]}`, names the method declared at `register_method`. Null = it rests on none.
        "method_defaults": {
            "type": ["object", "null"],
            "additionalProperties": False,
            "properties": {
                factor: {
                    "type": "array",
                    "minItems": 1,
                    "uniqueItems": True,
                    "items": {"type": "string", "minLength": 1, "maxLength": 128},
                }
                for factor in ("likely_exploitable", "internet_reachable", "pain")
            },
        },
        # The run configuration that produced the values (req-fedramp-20x-vdr-method-8): its entity id and the
        # version of its spine row when the run started. Null for a method with no configuration.
        "run_configuration_id": {"type": ["string", "null"], "format": "uuid"},
        "run_configuration_version": {"type": ["integer", "null"], "minimum": 1},
    }

    # run_configuration_id is a UUIDField: validated as its text (WORKAROUND(unified-systems-com/tap#1889)).
    FIELD_VALIDATION_SCHEMA: ClassVar[dict[str, Any]] = _uuid_text.validations(FIELD_CRUD_SCHEMA, ["run_configuration_id"])
    CREATE_REQUIRED: ClassVar[list[str]] = [
        "finding_source",
        "finding_source_key",
        "component_ref",
        "owner_kind",
        "owner_ref",
        "container_ref",
        "scheme",
    ]

    finding_source = models.CharField(
        max_length=64,
        blank=True,
        default="",
        help_text="The `source` of the exposure's finding, verbatim. Part of the identity.",
    )
    finding_source_key = models.CharField(
        max_length=512,
        blank=True,
        default="",
        db_index=True,
        help_text="The `source_key` of the exposure's finding, verbatim. Part of the identity.",
    )
    component_ref = models.CharField(
        max_length=1024,
        blank=True,
        default="",
        help_text="The exposure's `component_ref`, verbatim. Part of the identity.",
    )
    owner_kind = models.CharField(
        max_length=16,
        blank=True,
        default="",
        help_text="The exposure's `owner_kind`, verbatim. Part of the identity.",
    )
    owner_ref = models.CharField(
        max_length=1024,
        blank=True,
        default="",
        help_text="The exposure's `owner_ref`, verbatim. Part of the identity.",
    )
    container_ref = models.CharField(
        max_length=1024,
        blank=True,
        default="",
        help_text="The exposure's `container_ref`, verbatim. Part of the identity.",
    )
    scheme = models.CharField(
        max_length=64,
        blank=True,
        default="",
        db_index=True,
        help_text="The algorithm or method that made this evaluation (`max` for VDR-max). Part of the identity.",
    )
    likely_exploitable = models.BooleanField(
        null=True,
        blank=True,
        default=None,
        help_text="VER-EVA-ELX. Null = unobserved, which every Search reads as the worst case (true).",
    )
    internet_reachable = models.BooleanField(
        null=True,
        blank=True,
        default=None,
        help_text="VER-EVA-EIR. Null = unobserved, which every Search reads as the worst case (true).",
    )
    pain = models.CharField(  # noqa: DJ001  (req-fedramp-20x-vdr-evaluation-2)
        max_length=2,
        null=True,
        blank=True,
        default=None,
        help_text="VER-EVA-EPA, N0 to N5. Null or unbacked = read as N5. Counts only when a method backs it.",
    )
    evaluator = models.CharField(  # noqa: DJ001  (req-fedramp-20x-vdr-evaluation-2)
        max_length=255,
        null=True,
        blank=True,
        default=None,
        help_text="Who made the evaluation. Null = nobody has.",
    )
    evaluated_at = models.DateTimeField(
        null=True,
        blank=True,
        default=None,
        help_text="When the evaluation was made. Null = not yet evaluated.",
    )
    rationale = models.TextField(  # noqa: DJ001  (req-fedramp-20x-vdr-evaluation-2)
        null=True,
        blank=True,
        default=None,
        help_text="Why, in the evaluator's words. Null = unobserved.",
    )

    method_defaults = models.JSONField(
        null=True,
        blank=True,
        default=None,
        help_text=(
            "The documented defaults a method's value rests on, per factor: {factor: [name, ...]}, names its method "
            "declared. A column, not edges to the policy records, because every row would point at the same few nodes "
            "(George, Q162a). Null = no default."
        ),
    )
    run_configuration_id = models.UUIDField(
        null=True,
        blank=True,
        default=None,
        db_index=True,
        help_text="The run configuration that produced the values (Q162b). Null = the method has none.",
    )
    run_configuration_version = models.PositiveIntegerField(
        null=True,
        blank=True,
        default=None,
        help_text="That configuration's version when the run started.",
    )

    def validate_run_configuration_id(self) -> None:
        _uuid_text.check(self.run_configuration_id, self.FIELD_CRUD_SCHEMA["run_configuration_id"], "run_configuration_id")

    class Meta(BaseModel.Meta):
        db_table = "fedramp_20x_vdr__vdr_evaluation"
        # The configuration is both its id and its version, or neither (req-fedramp-20x-vdr-method-8): a half-written
        # reference names a configuration without the revision used, or a revision of nothing. The database holds it,
        # for every writer, as core holds a collection window's two bounds.
        constraints = [
            models.CheckConstraint(
                condition=(
                    models.Q(run_configuration_id__isnull=True, run_configuration_version__isnull=True)
                    | models.Q(run_configuration_id__isnull=False, run_configuration_version__isnull=False)
                ),
                name="vdr_evaluation_run_configuration_pair",
            )
        ]

    def get_name(self) -> str:
        return f"VDR {self.finding_source_key}"

    def __str__(self) -> str:
        return self.get_name()
