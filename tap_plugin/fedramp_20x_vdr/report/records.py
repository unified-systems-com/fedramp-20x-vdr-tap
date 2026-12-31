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
from datetime import UTC, date, datetime, time, timedelta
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
#: exposure closed any other way. Never remediated (Q52 option a). A withdrawn record is left out of every document, so
#: the reports show the environment as it is now (Q55b option F3); the run summary counts them by reason.
WITHDRAWN = "withdrawn"
#: The exposure closed because another exposure replaced it while its finding was still open: its key changed, or its
#: container stopped while another runs the same image (`req-fedramp-20x-vdr-supersession`). Nothing was remediated, and
#: none of FedRAMP's four final dispositions is true of it. A superseded record is left out of every document, as a
#: withdrawn one is; the finding is reported under the exposures that replaced it (George, Q263a, 2026-12-18).
SUPERSEDED = "superseded"
#: The exposure closed because its finding left the grid, or lost its vulnerability, with no fix: every finding it had
#: was deleted, or one was still open when it closed and concerned no vulnerability then
#: (`req-fedramp-20x-vdr-supersession-9`). Nothing was remediated. Such a record is left out of every document, as a
#: withdrawn one is, and the run summary counts them by reason (George, Q456).
FINDING_GONE = "finding-gone"

_FINAL_DISPOSITION = {
    FALSE_POSITIVE: "False Positive",
    REMEDIATED: "Remediated",
    FULLY_MITIGATED: "Fully Mitigated",
    PARTIALLY_MITIGATED: "Partially Mitigated",
}
_INLINE = "inline-mitigations-already-exist"
_ACCEPTING_KINDS = frozenset({"accepted-risk", "operational-requirement"})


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
    #: The exception's natural key, `(source, source_key)`: what a consolidated record's id names as the thing that made
    #: it accepted (`req-fedramp-20x-vdr-grouping`). Empty when the caller did not read it; such a record is not consolidated.
    key: tuple[str, str] = ("", "")


@dataclass(frozen=True)
class ExposureFacts:
    """What the grid observed about one exposure, reduced by the caller.

    `pain` is the scheme's method-backed level, and `likely_exploitable` and `internet_reachable` the analysis
    resolutions, each None when unknown.
    `evaluated_at` is set only when the evaluation is complete. `closed_at` is the latest transition into closed or
    resolved, from history. `superseded_at` is set when the exposure reads closed and was replaced, not remediated; a
    record for it is never written. The `predecessor_` fields and `replaces` describe the exposures this one replaced,
    through a chain of any length (`req-fedramp-20x-vdr-supersession`). `withdrawn_at` is set when the finding's withdrawal, not a remediation, ended the exposure:
    the finding is `withdrawn` at the report instant and went so no later than the exposure closed. `pain_versions` is
    the evaluation's PAIN history, oldest first. `finding_gone_at` is set when the exposure reads closed and its finding
    is gone with no fix (`req-fedramp-20x-vdr-supersession-9`); a record for it is never written either.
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
    #: compliance_core's `withdrawal_reason` at the report instant, when `withdrawn_at` is set. An open vocabulary:
    #: `not_returned`, `target_not_returned` and `ignored_at_source` by convention; None or any other value is a
    #: withdrawal for an unknown reason, never refused.
    withdrawal_reason: str | None = None
    exceptions: tuple[ExceptionFacts, ...] = ()
    cve_ids: tuple[str, ...] = ()
    kev: bool = False
    kev_added: date | None = None
    kev_due_date: date | None = None
    epss_score: float | None = None
    epss_date: date | None = None
    #: The current vendor VEX statements on the exposure's package stream (`req-fedramp-20x-vdr-vex`), cited only.
    vex: tuple[Mapping[str, Any], ...] = ()
    #: When the exposure closed superseded, else None. Set, it is the first row of the disposition table.
    superseded_at: datetime | None = None
    #: The `providerTrackingId`s of the exposures that replaced it, when `superseded_at` is set (the run summary).
    superseded_by: tuple[str, ...] = ()
    #: The `providerTrackingId`s of every exposure this one replaced, sorted; cited in its supplementary text (Q264a).
    replaces: tuple[str, ...] = ()
    #: The earliest time an exposure this one replaced had its evaluation complete, else None (Q264b).
    predecessor_evaluated_at: datetime | None = None
    #: The PAIN history of each replaced exposure's evaluation, one sequence each; only their reductions are used (Q264d).
    predecessor_pain_versions: tuple[tuple[tuple[datetime, str | None], ...], ...] = ()
    #: When the exposure closed with its finding gone (deleted, or open and unlinked at the closing), else None.
    finding_gone_at: datetime | None = None
    #: Why, when `finding_gone_at` is set: `supersession.FINDING_DELETED` or `supersession.FINDING_UNLINKED`.
    finding_gone_reason: str | None = None
    #: The earliest time an exposure that held one of this one's current findings before it did had its evaluation
    #: complete, else None (`req-fedramp-20x-vdr-supersession-10`, Q457). A time only: nothing else of theirs is taken.
    held_before_evaluated_at: datetime | None = None
    #: The host groups the report configuration names that the exposure's one host is a member of at the report instant,
    #: each `(host_group_type, stable_id)`. Empty when no group is named, the exposure has a container or no single host,
    #: or its host is in none. Exactly one makes the record a candidate for consolidation (`req-fedramp-20x-vdr-grouping`).
    host_groups: tuple[tuple[str, str], ...] = ()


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


def evaluation_completed_at(facts: ExposureFacts) -> datetime | None:
    """`evaluationCompletedAt`: when the exposure's evaluation was first complete, counting the exposures it replaced
    and the exposures that held its findings before it.

    None until its own evaluation is complete: a rating, LEV or IRV is never taken from another exposure (Q264c, Q457),
    so it reads as unevaluated until a method evaluates it. Once it is, the time is the earliest of its own, its
    predecessors' and that of any exposure that held one of its current findings before, so neither a change of
    identity nor a finding moving between open exposures moves the clocks later (Q264b, Q457). The exposure can
    therefore be overdue at the moment it is evaluated.
    """
    if facts.evaluated_at is None:
        return None
    carried = (facts.predecessor_evaluated_at, facts.held_before_evaluated_at)
    return min([facts.evaluated_at, *(at for at in carried if at is not None)])


def _anchor(facts: ExposureFacts) -> datetime:
    return evaluation_completed_at(facts) or facts.detected_at or facts.created_at


def disposition(facts: ExposureFacts, generated_at: datetime, tf: Timeframes) -> Disposition:
    """The first matching row of the disposition table (`req-fedramp-20x-vdr-mapping`)."""
    if facts.superseded_at is not None:
        # First, before any exception: it is no record at all, and its finding is reported under its successors.
        return Disposition(SUPERSEDED, since=facts.superseded_at)
    excs = facts.exceptions
    for e in sorted(excs, key=lambda x: x.in_force_since, reverse=True):
        if e.kind == "false-positive" or (e.kind == "not-affected" and e.justification != _INLINE):
            return Disposition(FALSE_POSITIVE, since=e.in_force_since, exception=e)
    if facts.withdrawn_at is not None:
        return Disposition(WITHDRAWN, since=facts.withdrawn_at)
    if facts.finding_gone_at is not None:
        # Beside withdrawn, and before remediated: the exposure closed, and nothing was fixed (Q456).
        return Disposition(FINDING_GONE, since=facts.finding_gone_at)
    if not facts.open:
        return Disposition(REMEDIATED, since=facts.closed_at)
    for e in excs:
        # Q200: a mitigated exception never makes an exposure fully mitigated by PAIN; it is partially mitigated below.
        if e.kind == "not-affected" and e.justification == _INLINE:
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
    return overdue_with_deadline(facts, generated_at, tf)[0]


def overdue_with_deadline(
    facts: ExposureFacts, generated_at: datetime, tf: Timeframes
) -> tuple[dict[str, Any], datetime | None]:
    """`overdueStatus` and the deadline it was judged against, None when FedRAMP sets none for the rating.

    The deadline lets a consolidated record take the status of its member with the earliest one
    (`req-fedramp-20x-vdr-grouping`); `overdue` is this function's first value, unchanged.
    """
    if facts.kev and facts.kev_due_date is not None and facts.kev_due_date < generated_at.date():
        status = {"isOverdue": True, "explanation": f"Past the CISA KEV due date {facts.kev_due_date.isoformat()} (VDR-TFR-KEV)"}
        return status, datetime.combine(facts.kev_due_date, time.max, tzinfo=UTC)
    detected = facts.detected_at or facts.created_at
    if facts.evaluated_at is None and detected + timedelta(hours=tf.evaluation_hours) <= generated_at:
        days = tf.evaluation_hours // 24
        status = {
            "isOverdue": True,
            "explanation": f"Not evaluated within {days} days of detection (VER-TFR-EVU, class {tf.fedramp_class})",
        }
        return status, detected + timedelta(hours=tf.evaluation_hours)
    pain = facts.pain or "N5"
    column = exposure_column(facts.likely_exploitable, facts.internet_reachable)
    hours = tf.deadline_hours(pain, column)
    if hours is None:
        return {"isOverdue": False, "explanation": f"No FedRAMP timeframe for {pain}"}, None
    anchor_name = "evaluation" if facts.evaluated_at else "detection"
    due = _anchor(facts) + timedelta(hours=hours)
    assumed = [n for n, v in (("PAIN", facts.pain), ("LEV", facts.likely_exploitable), ("IRV", facts.internet_reachable)) if v is None]
    worst = f"; read as worst case: {', '.join(assumed)}" if assumed else ""
    cell = f"class {tf.fedramp_class}, {pain}, {column}"
    if due <= generated_at:
        return {"isOverdue": True, "explanation": f"Past {hours} hours from {anchor_name} ({cell}; VDR-TFR-PVR){worst}"}, due
    return {"isOverdue": False, "explanation": f"Due {due.date().isoformat()} ({cell}; VDR-TFR-PVR){worst}"}, due


def supplementary_parts(facts: ExposureFacts, scheme: str) -> list[tuple[int, str]]:
    """The items of `supplementaryRiskInformation`, each with its place in the text, in order.

    The place lets a consolidated record keep the same order over its members' items, each once
    (`req-fedramp-20x-vdr-grouping`).
    """
    parts: list[tuple[int, str]] = []
    if facts.cve_ids:
        parts.append((0, "CVE " + ", ".join(facts.cve_ids)))
    if facts.kev:
        kev = "Listed in CISA KEV"
        if facts.kev_added:
            kev += f" on {facts.kev_added.isoformat()}"
        if facts.kev_due_date:
            kev += f", due {facts.kev_due_date.isoformat()}"
        parts.append((1, kev))
    if facts.epss_score is not None:
        parts.append((2, f"EPSS {facts.epss_score:.5f}" + (f" as of {facts.epss_date.isoformat()}" if facts.epss_date else "")))
    if not facts.evaluated:
        parts.append((3, f"Not evaluated under scheme {scheme}"))
    elif facts.pain is None:
        parts.append((3, "Not rated"))
    if facts.likely_exploitable is None:
        parts.append((4, "Likely exploitability not analyzed"))
    if facts.internet_reachable is None:
        parts.append((5, "Internet reachability not analyzed"))
    if facts.detected_at is None:
        parts.append((6, "The source gave no detection time"))
    if facts.replaces:
        parts.append(
            (7, "Replaces " + ", ".join(facts.replaces) + " (the same finding under a changed identity; nothing was remediated)")
        )
    for statement in facts.vex:  # req-fedramp-20x-vdr-vex-7: every current statement, whatever its status (Q40)
        parts.append((8, vendor_statement(statement)))
    return parts


def _supplementary(facts: ExposureFacts, scheme: str) -> str:
    return "; ".join(text for _place, text in supplementary_parts(facts, scheme))


def vendor_statement(statement: Mapping[str, Any]) -> str:
    """One vendor VEX statement as the report cites it: author, status, justification, and the advisory for `fixed`."""
    text = f"vendor statement: {statement.get('author') or statement.get('source') or 'unknown'} says {statement.get('status')}"
    if statement.get("justification"):
        text += f", {statement['justification']}"
    if statement.get("status") == "fixed" and statement.get("action_statement"):
        text += f" ({statement['action_statement']})"
    return text


def vulnerability_description(facts: ExposureFacts) -> str:
    """`vulnerabilityDescription` before the screen: the vulnerabilities the findings concern, else the finding's name."""
    if facts.vulnerabilities:
        return "; ".join(f"{vid} {title}".strip() for vid, title in facts.vulnerabilities)
    return facts.finding_name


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

    description = vulnerability_description(facts)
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
    completed = evaluation_completed_at(facts)
    if completed is not None:
        record["evaluationCompletedAt"] = instant(completed)
    if facts.internet_reachable is not None:
        record["isInternetReachable"] = facts.internet_reachable
    if facts.likely_exploitable is not None:
        record["isLikelyExploitable"] = facts.likely_exploitable
    if facts.pain is not None and disp.value != FALSE_POSITIVE:
        record["currentRating"] = int(facts.pain[1:])
    events = reductions(facts.pain_versions)
    # Q264d: the reductions of the exposures it replaced happened to this vulnerability, so they are kept, in time order.
    # Each sequence is reduced by itself: a lower first rating here than a predecessor's last is not a reduction event,
    # because no rating carries over (Q264c).
    inherited = [e for versions in facts.predecessor_pain_versions for e in (reductions(versions) or [])]
    if inherited:
        events = sorted([*inherited, *(events or [])], key=lambda e: e["reducedAt"])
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
    facts: ExposureFacts, disp: Disposition, tf: Timeframes, removals: list[Removal] | None = None, *, tid: str | None = None
) -> tuple[str, bool]:
    """The rationale, and whether it was recorded empty (the run warns, naming the exception).

    `tid` is the record a cut is reported under: the exposure's own id unless a consolidated record is given."""
    if disp.by_rule or disp.exception is None:
        basis = "evaluation" if facts.evaluated_at else "detection"
        days = tf.acceptance_hours // 24
        return f"Not fully mitigated or remediated within {days} days of {basis} (VER-TFR-MAV)", False
    kind = disp.exception.kind or "unspecified"
    text = disp.exception.description.strip()
    if not text:
        return f"{kind} exception recorded with no rationale", True
    cuts = removals if removals is not None else []
    return scrub(tid or tracking_id(facts.key), "acceptanceRationale", f"{kind}: {text}", cuts), False


@dataclass
class Documents:
    """The three documents of one run, the warnings to report, and every cut the screen made (for the run report)."""

    vdt: dict[str, Any]
    avi: dict[str, Any]
    mrh: dict[str, Any]
    warnings: list[str] = field(default_factory=list)
    removals: list[Removal] = field(default_factory=list)
    #: `{providerTrackingId: withdrawal_reason}` of each withdrawn record left out of all three documents (Q55b F3).
    withdrawn: dict[str, str | None] = field(default_factory=dict)
    #: `{providerTrackingId: its successors' ids}` of each superseded record left out of all three documents (Q263a).
    superseded: dict[str, tuple[str, ...]] = field(default_factory=dict)
    #: `{providerTrackingId: finding_deleted or finding_unlinked}` of each record left out of all three documents
    #: because its finding is gone with no fix (Q456).
    finding_gone: dict[str, str | None] = field(default_factory=dict)
    #: What the host group pass did, None when the configuration names no group (`req-fedramp-20x-vdr-grouping-10`).
    consolidation: Any = None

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
    host_groups: Sequence[tuple[str, str]] = (),
) -> Documents:
    """The `vdt`, `avi` and `mrh` documents. `limit` caps each document's records (the self-test passes 1).

    `host_groups` are the host groups the report configuration names, each `(host_group_type, stable_id)`. With none
    the documents are what they were before `req-fedramp-20x-vdr-grouping`: the pass is not entered. With any, the
    records `report.consolidate` plans to consolidate are left out of the loop below and written by it instead.
    """
    exposures = sorted(exposures, key=lambda f: tracking_id(f.key))
    plan = None
    if host_groups:
        from .consolidate import plan_consolidation, write_consolidated

        plan = plan_consolidation(exposures, host_groups, lambda facts: disposition(facts, generated_at, tf))
    vdt_rows: list[dict[str, Any]] = []
    avi_rows: list[dict[str, Any]] = []
    active_all: list[dict[str, Any]] = []
    accepted_all: list[dict[str, Any]] = []
    warnings: list[str] = []
    removals: list[Removal] = []
    withdrawn: dict[str, str | None] = {}
    superseded: dict[str, tuple[str, ...]] = {}
    finding_gone: dict[str, str | None] = {}
    for facts in exposures:
        disp = disposition(facts, generated_at, tf)
        if disp.value == SUPERSEDED:
            superseded[tracking_id(facts.key)] = facts.superseded_by
            continue
        if disp.value == WITHDRAWN:
            withdrawn[tracking_id(facts.key)] = facts.withdrawal_reason
            continue
        if disp.value == FINDING_GONE:
            finding_gone[tracking_id(facts.key)] = facts.finding_gone_reason
            continue
        if plan is not None and plan.consolidates(facts):
            continue  # written once for its group, below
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

    if plan is not None:
        write_consolidated(
            plan, vdt_rows=vdt_rows, avi_rows=avi_rows, active_all=active_all, accepted_all=accepted_all,
            periods=periods, generated_at=generated_at, tf=tf, scheme=scheme, removals=removals, warnings=warnings,
        )  # fmt: skip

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
        withdrawn=dict(sorted(withdrawn.items())),
        superseded=dict(sorted(superseded.items())),
        finding_gone=dict(sorted(finding_gone.items())),
        removals=removals,
        consolidation=None if plan is None else plan.summary(),
    )
