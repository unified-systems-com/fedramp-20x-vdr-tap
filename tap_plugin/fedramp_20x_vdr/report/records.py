"""One exposure's FedRAMP record, and the three documents (`req-fedramp-20x-vdr-mapping`, `-report`, `-period`).

Pure: the caller reads the grid and hands in `ExposureFacts`, already reduced to what was observed (backed factors,
exceptions in force at the report instant, history-derived transition times). Every function here is a function of
its arguments, so the mapping is tested as a table and a run's documents are reproducible from its inputs.

The rule throughout: a field is written only from an observed value; an optional field with no value is omitted.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import Any

from ..levels import exposure_column
from .screen import Removal, scrub

#: The exposure's natural key (`req-fedramp-20x-vdr-exposure`), in order. The same as `regscale`'s, so both name an
#: exposure alike (`req-fedramp-20x-vdr-mapping-2`).
EXPOSURE_KEY_FIELDS: tuple[str, ...] = (
    "finding_source", "finding_source_key", "component_ref", "owner_kind", "owner_ref", "container_ref",
)

FALSE_POSITIVE = "false-positive"
REMEDIATED = "remediated"
FULLY_MITIGATED = "fully-mitigated"
ACCEPTED = "accepted"
PARTIALLY_MITIGATED = "partially-mitigated"
ACTIVE = "active"
#: The finding was withdrawn (compliance_core status `withdrawn`: the scanner stopped observing it, not a fix) before the
#: exposure closed any other way. Never remediated (Q52 option a). FedRAMP's `finalDisposition` has no value for it, so
#: `build_documents` refuses one until its rendering is ruled.
WITHDRAWN = "withdrawn"

_FINAL_DISPOSITION = {
    FALSE_POSITIVE: "False Positive",
    REMEDIATED: "Remediated",
    FULLY_MITIGATED: "Fully Mitigated",
    PARTIALLY_MITIGATED: "Partially Mitigated",
}
_INLINE = "inline-mitigations-already-exist"
_ACCEPTING_KINDS = frozenset({"accepted-risk", "operational-requirement"})


class WithdrawnNotRendered(ValueError):
    """A record's disposition is `withdrawn`, which the documents cannot carry yet; nothing is built.

    FedRAMP's `finalDisposition` is Fully Mitigated, Partially Mitigated, Remediated or False Positive, and is omitted
    only while a record is still active, so a withdrawn record has no faithful rendering until one is ruled. Failing
    names every such record rather than reporting it remediated, active or not at all.
    """

    def __init__(self, tracking_ids: Sequence[str]) -> None:
        self.tracking_ids = sorted(tracking_ids)
        super().__init__(
            f"{len(self.tracking_ids)} withdrawn record(s) have no report rendering yet (FedRAMP finalDisposition has "
            f"no withdrawn value): {', '.join(self.tracking_ids)}"
        )


def tracking_id(key: Mapping[str, str]) -> str:
    """`vdr-exposure:` and the SHA-256 of the exposure key's canonical JSON; stable across runs, grids and channels."""
    canon = json.dumps(
        {f: key.get(f, "") for f in EXPOSURE_KEY_FIELDS}, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    )
    return "vdr-exposure:" + hashlib.sha256(canon.encode("utf-8")).hexdigest()


def instant(value: datetime) -> str:
    """An aware datetime as RFC 3339 in UTC with a `Z`, to the second."""
    if value.tzinfo is None:
        raise ValueError("a report instant must be timezone-aware")
    return value.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class ExceptionFacts:
    """A compliance exception in force at the report instant, covering the exposure's finding."""

    kind: str | None
    justification: str | None
    description: str
    in_force_since: datetime


@dataclass(frozen=True)
class ExposureFacts:
    """What the grid observed about one exposure, reduced by the caller.

    `pain`, `likely_exploitable` and `internet_reachable` are backed values (`backed_factors`) or None when unknown.
    `evaluated_at` is set only when the evaluation is complete. `closed_at` is the latest transition into closed or
    resolved, from history. `withdrawn_at` is set when the finding's withdrawal, not a remediation, ended the exposure:
    the finding is `withdrawn` at the report instant and went so no later than the exposure closed. `pain_versions` is the evaluation's PAIN history, oldest first.
    """

    key: Mapping[str, str]
    open: bool
    detected_at: datetime | None
    created_at: datetime
    detection_source: str
    finding_name: str
    vulnerabilities: tuple[tuple[str, str], ...] = ()
    evaluated: bool = False
    likely_exploitable: bool | None = None
    internet_reachable: bool | None = None
    pain: str | None = None
    evaluated_at: datetime | None = None
    pain_versions: tuple[tuple[datetime, str | None], ...] = ()
    closed_at: datetime | None = None
    withdrawn_at: datetime | None = None
    exceptions: tuple[ExceptionFacts, ...] = ()
    cve_ids: tuple[str, ...] = ()
    kev: bool = False
    kev_added: date | None = None
    kev_due_date: date | None = None
    epss_score: float | None = None
    epss_date: date | None = None
    #: The current vendor VEX statements on the exposure's package stream (`req-fedramp-20x-vdr-vex`), cited only.
    vex: tuple[Mapping[str, Any], ...] = ()


@dataclass(frozen=True)
class Timeframes:
    """The configured class's timeframe rows (`req-fedramp-20x-vdr-timeframe`), as plain values."""

    fedramp_class: str
    evaluation_hours: int
    acceptance_hours: int
    deadline_hours: Callable[[str, str], int | None]


@dataclass(frozen=True)
class Disposition:
    value: str
    since: datetime | None = None
    exception: ExceptionFacts | None = None
    by_rule: bool = False


def _anchor(facts: ExposureFacts) -> datetime:
    return facts.evaluated_at or facts.detected_at or facts.created_at


def disposition(facts: ExposureFacts, generated_at: datetime, tf: Timeframes) -> Disposition:
    """The first matching row of the disposition table (`req-fedramp-20x-vdr-mapping`)."""
    excs = facts.exceptions
    for e in sorted(excs, key=lambda x: x.in_force_since, reverse=True):
        if e.kind == "false-positive" or (e.kind == "not-affected" and e.justification != _INLINE):
            return Disposition(FALSE_POSITIVE, since=e.in_force_since, exception=e)
    if facts.withdrawn_at is not None:
        return Disposition(WITHDRAWN, since=facts.withdrawn_at)
    if not facts.open:
        return Disposition(REMEDIATED, since=facts.closed_at)
    for e in excs:
        if (e.kind == "not-affected" and e.justification == _INLINE) or (e.kind == "mitigated" and facts.pain == "N0"):
            return Disposition(FULLY_MITIGATED, exception=e)
    for e in excs:
        if e.kind in _ACCEPTING_KINDS:
            return Disposition(ACCEPTED, exception=e)
    if _anchor(facts) + timedelta(hours=tf.acceptance_hours) <= generated_at:
        return Disposition(ACCEPTED, by_rule=True)
    for e in excs:
        if e.kind == "mitigated":
            return Disposition(PARTIALLY_MITIGATED, exception=e)
    return Disposition(ACTIVE)


def in_period(disp: Disposition, period_from: datetime, period_to: datetime) -> bool:
    """Whether a record belongs in a `vdt` or `avi` period: anything still live, or a closing inside the period."""
    if disp.value in (FALSE_POSITIVE, REMEDIATED):
        return disp.since is not None and period_from < disp.since <= period_to
    return True


def reductions(versions: Sequence[tuple[datetime, str | None]]) -> list[dict[str, Any]] | None:
    """Each version whose PAIN is lower than the previous non-null PAIN; None when never rated, [] when never lowered."""
    events: list[dict[str, Any]] = []
    previous: str | None = None
    for at, pain in versions:
        if pain is None:
            continue
        if previous is not None and int(pain[1:]) < int(previous[1:]):
            events.append({"reducedAt": instant(at), "rating": int(pain[1:])})
        previous = pain
    return None if previous is None else events


def overdue(facts: ExposureFacts, generated_at: datetime, tf: Timeframes) -> dict[str, Any]:
    """`overdueStatus`, first match (`req-fedramp-20x-vdr-mapping`); unknown factors read as the worst case."""
    if facts.kev and facts.kev_due_date is not None and facts.kev_due_date < generated_at.date():
        return {"isOverdue": True, "explanation": f"Past the CISA KEV due date {facts.kev_due_date.isoformat()} (VDR-TFR-KEV)"}
    detected = facts.detected_at or facts.created_at
    if facts.evaluated_at is None and detected + timedelta(hours=tf.evaluation_hours) <= generated_at:
        days = tf.evaluation_hours // 24
        return {
            "isOverdue": True,
            "explanation": f"Not evaluated within {days} days of detection (VER-TFR-EVU, class {tf.fedramp_class})",
        }
    pain = facts.pain or "N5"
    column = exposure_column(facts.likely_exploitable, facts.internet_reachable)
    hours = tf.deadline_hours(pain, column)
    if hours is None:
        return {"isOverdue": False, "explanation": f"No FedRAMP timeframe for {pain}"}
    anchor_name = "evaluation" if facts.evaluated_at else "detection"
    due = _anchor(facts) + timedelta(hours=hours)
    assumed = [n for n, v in (("PAIN", facts.pain), ("LEV", facts.likely_exploitable), ("IRV", facts.internet_reachable)) if v is None]
    worst = f"; read as worst case: {', '.join(assumed)}" if assumed else ""
    cell = f"class {tf.fedramp_class}, {pain}, {column}"
    if due <= generated_at:
        return {"isOverdue": True, "explanation": f"Past {hours} hours from {anchor_name} ({cell}; VDR-TFR-PVR){worst}"}
    return {"isOverdue": False, "explanation": f"Due {due.date().isoformat()} ({cell}; VDR-TFR-PVR){worst}"}


def _supplementary(facts: ExposureFacts, scheme: str) -> str:
    parts: list[str] = []
    if facts.cve_ids:
        parts.append("CVE " + ", ".join(facts.cve_ids))
    if facts.kev:
        kev = "Listed in CISA KEV"
        if facts.kev_added:
            kev += f" on {facts.kev_added.isoformat()}"
        if facts.kev_due_date:
            kev += f", due {facts.kev_due_date.isoformat()}"
        parts.append(kev)
    if facts.epss_score is not None:
        parts.append(f"EPSS {facts.epss_score:.5f}" + (f" as of {facts.epss_date.isoformat()}" if facts.epss_date else ""))
    if not facts.evaluated:
        parts.append(f"Not evaluated under scheme {scheme}")
    else:
        if facts.pain is None:
            parts.append("Not rated")
        if facts.likely_exploitable is None:
            parts.append("LEV not evaluated")
        if facts.internet_reachable is None:
            parts.append("IRV not evaluated")
    if facts.detected_at is None:
        parts.append("The source gave no detection time")
    for statement in facts.vex:  # req-fedramp-20x-vdr-vex-7: every current statement, whatever its status (Q40)
        parts.append(vendor_statement(statement))
    return "; ".join(parts)


def vendor_statement(statement: Mapping[str, Any]) -> str:
    """One vendor VEX statement as the report cites it: author, status, justification, and the advisory for `fixed`."""
    text = f"vendor statement: {statement.get('author') or statement.get('source') or 'unknown'} says {statement.get('status')}"
    if statement.get("justification"):
        text += f", {statement['justification']}"
    if statement.get("status") == "fixed" and statement.get("action_statement"):
        text += f" ({statement['action_statement']})"
    return text


def detail(
    facts: ExposureFacts,
    disp: Disposition,
    generated_at: datetime,
    tf: Timeframes,
    scheme: str,
    removals: list[Removal] | None = None,
) -> dict[str, Any]:
    """`vulnerabilityDetail` for one exposure, every text scrubbed (`req-fedramp-20x-vdr-mapping-11`)."""
    tid = tracking_id(facts.key)
    cuts = removals if removals is not None else []

    def clean(name: str, text: str) -> str:
        return scrub(tid, name, text, cuts)

    if facts.vulnerabilities:
        description = "; ".join(f"{vid} {title}".strip() for vid, title in facts.vulnerabilities)
    else:
        description = facts.finding_name
    record: dict[str, Any] = {
        "providerTrackingId": tid,
        "detection": {
            "detectedAt": instant(facts.detected_at or facts.created_at),
            "detectionSource": clean("detection.detectionSource", facts.detection_source),
        },
        "vulnerabilityDescription": clean("vulnerabilityDescription", description),
    }
    if facts.pain is not None:
        record["potentialAgencyImpact"] = clean("potentialAgencyImpact", f"{facts.pain} under scheme {scheme}")
    if facts.evaluated_at is not None:
        record["evaluationCompletedAt"] = instant(facts.evaluated_at)
    if facts.internet_reachable is not None:
        record["isInternetReachable"] = facts.internet_reachable
    if facts.likely_exploitable is not None:
        record["isLikelyExploitable"] = facts.likely_exploitable
    if facts.pain is not None and disp.value != FALSE_POSITIVE:
        record["currentRating"] = int(facts.pain[1:])
    events = reductions(facts.pain_versions)
    if events is not None:
        record["painReductionEvents"] = events
    if disp.value not in (FALSE_POSITIVE, REMEDIATED):
        status = overdue(facts, generated_at, tf)
        status["explanation"] = clean("overdueStatus.explanation", status["explanation"])
        record["overdueStatus"] = status
    supplementary = _supplementary(facts, scheme)
    if supplementary:
        record["supplementaryRiskInformation"] = clean("supplementaryRiskInformation", supplementary)
    if disp.value in _FINAL_DISPOSITION:
        record["finalDisposition"] = _FINAL_DISPOSITION[disp.value]
    return record


def acceptance_rationale(
    facts: ExposureFacts, disp: Disposition, tf: Timeframes, removals: list[Removal] | None = None
) -> tuple[str, bool]:
    """The rationale, and whether it was recorded empty (the run warns, naming the exception)."""
    if disp.by_rule or disp.exception is None:
        basis = "evaluation" if facts.evaluated_at else "detection"
        days = tf.acceptance_hours // 24
        return f"Not fully mitigated or remediated within {days} days of {basis} (VER-TFR-MAV)", False
    kind = disp.exception.kind or "unspecified"
    text = disp.exception.description.strip()
    if not text:
        return f"{kind} exception recorded with no rationale", True
    cuts = removals if removals is not None else []
    return scrub(tracking_id(facts.key), "acceptanceRationale", f"{kind}: {text}", cuts), False


@dataclass
class Documents:
    """The three documents of one run, the warnings to report, and every cut the screen made (for the run report)."""

    vdt: dict[str, Any]
    avi: dict[str, Any]
    mrh: dict[str, Any]
    warnings: list[str] = field(default_factory=list)
    removals: list[Removal] = field(default_factory=list)

    def by_kind(self) -> dict[str, dict[str, Any]]:
        return {"vdt": self.vdt, "avi": self.avi, "mrh": self.mrh}


def build_documents(
    exposures: Iterable[ExposureFacts],
    *,
    uri: str,
    periods: Mapping[str, tuple[datetime, datetime]],
    generated_at: datetime,
    tf: Timeframes,
    scheme: str,
    limit: int | None = None,
) -> Documents:
    """The `vdt`, `avi` and `mrh` documents. `limit` caps each document's records (the self-test passes 1)."""
    vdt_rows: list[dict[str, Any]] = []
    avi_rows: list[dict[str, Any]] = []
    active_all: list[dict[str, Any]] = []
    accepted_all: list[dict[str, Any]] = []
    warnings: list[str] = []
    removals: list[Removal] = []
    withdrawn: list[str] = []
    for facts in sorted(exposures, key=lambda f: tracking_id(f.key)):
        disp = disposition(facts, generated_at, tf)
        if disp.value == WITHDRAWN:
            withdrawn.append(tracking_id(facts.key))
            continue
        record = detail(facts, disp, generated_at, tf, scheme, removals)
        if disp.value == ACCEPTED:
            rationale, empty = acceptance_rationale(facts, disp, tf, removals)
            if empty:
                warnings.append(f"{record['providerTrackingId']}: accepting exception recorded with no rationale")
            entry = {"vulnerabilityDetail": record, "acceptanceRationale": rationale}
            accepted_all.append(entry)
            if in_period(disp, *periods["avi"]):
                avi_rows.append(entry)
        else:
            active_all.append(record)
            if in_period(disp, *periods["vdt"]):
                vdt_rows.append(record)

    if withdrawn:
        raise WithdrawnNotRendered(withdrawn)

    def cap(rows: list[Any]) -> list[Any]:
        return rows if limit is None else rows[:limit]

    # mrh is one document with two arrays: the limit is shared, active records first.
    mrh_active = cap(active_all)
    mrh_accepted = accepted_all if limit is None else accepted_all[: max(0, limit - len(mrh_active))]

    def period(kind: str) -> dict[str, str]:
        start, end = periods[kind]
        if not start < end:
            raise ValueError(f"{kind} period does not run forward: {instant(start)} to {instant(end)}")
        return {"from": instant(start), "to": instant(end)}

    return Documents(
        vdt={"certificationPackageOverviewUri": uri, "reportPeriod": period("vdt"), "vulnerabilities": cap(vdt_rows)},
        avi={"certificationPackageOverviewUri": uri, "reportPeriod": period("avi"), "acceptedVulnerabilities": cap(avi_rows)},
        mrh={
            "certificationPackageOverviewUri": uri,
            "generatedAt": instant(generated_at),
            "activeVulnerabilities": mrh_active,
            "acceptedVulnerabilities": mrh_accepted,
        },
        warnings=warnings,
        removals=removals,
    )
