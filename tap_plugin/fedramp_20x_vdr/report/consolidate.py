"""Host group consolidation: the duplicate records of a named host group's hosts, written as one record.

`req-fedramp-20x-vdr-grouping` (FedRAMP VER-EVA-GRV). A pass over the records the report has already decided: it reads
`ExposureFacts` and their dispositions and writes records, and nothing here reads or writes the grid. It is entered only
when the report configuration names a host group; with none, `records.build_documents` never imports this module.

Pure, like `records`: every function is a function of its arguments.
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .records import (
    _FINAL_DISPOSITION,
    ACCEPTED,
    FALSE_POSITIVE,
    FINDING_GONE,
    REMEDIATED,
    SUPERSEDED,
    WITHDRAWN,
    Disposition,
    ExposureFacts,
    Timeframes,
    acceptance_rationale,
    evaluation_completed_at,
    in_period,
    instant,
    overdue_with_deadline,
    reductions,
    supplementary_parts,
    tracking_id,
    vulnerability_description,
)
from .screen import Removal, scrub

#: What a record accepted by the 192-day rule names as the thing that made it accepted.
ACCEPTED_BY_RULE = "VER-TFR-MAV"


def discriminators(facts: ExposureFacts, disp: Disposition) -> dict[str, Any] | None:
    """Every discriminator of the grouping for one record, or None when the record is never consolidated.

    Never consolidated: a record whose host is in no named group or in several, one with a container or no single host
    (the caller leaves `host_groups` empty for those), one whose findings concern no vulnerability (nothing says two
    such records are the same vulnerability), and one accepted by an exception whose key was not read.
    """
    if len(facts.host_groups) != 1:
        return None
    vuln_ids = sorted({vid for vid, _title in facts.vulnerabilities if vid})
    if not vuln_ids:
        return None
    accepted_by: dict[str, Any] | None = None
    if disp.value == ACCEPTED:
        if disp.by_rule or disp.exception is None:
            accepted_by = {"rule": ACCEPTED_BY_RULE}
        elif all(disp.exception.key):
            accepted_by = {"exception": {"source": disp.exception.key[0], "source_key": disp.exception.key[1]}}
        else:
            return None
    group_type, stable_id = facts.host_groups[0]
    return {
        "host_group": {"host_group_type": group_type, "stable_id": stable_id},
        "finding_source": facts.key.get("finding_source", ""),
        "vuln_ids": vuln_ids,
        "component_ref": facts.key.get("component_ref", ""),
        "disposition": disp.value,
        "accepted_by": accepted_by,
        "rated": facts.pain is not None,
        "reachability_covered": facts.internet_reachable is not None,
        "exploitability_covered": facts.likely_exploitable is not None,
    }


def group_tracking_id(found: Mapping[str, Any]) -> str:
    """`vdr-group:` and the SHA-256 of the canonical JSON of every discriminator; it names no host."""
    canon = json.dumps(found, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "vdr-group:" + hashlib.sha256(canon.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Consolidated:
    """One consolidated record's members, in `providerTrackingId` order, with the disposition each was given."""

    tracking_id: str
    host_group: tuple[str, str]
    disposition: str
    members: tuple[tuple[ExposureFacts, Disposition], ...]


@dataclass
class ConsolidationSummary:
    """What the pass did, for the run summary and never the documents (`req-fedramp-20x-vdr-grouping-10`).

    `groups` is `{(host_group_type, stable_id): (records consolidated, records written for them)}` for every named
    group, counted over the historical document, which holds every record. `several` is the number of records left
    as they were because their host is in more than one named group.
    """

    groups: dict[tuple[str, str], tuple[int, int]] = field(default_factory=dict)
    several: int = 0


@dataclass
class Plan:
    """Which records are consolidated, decided once for all three documents."""

    named: tuple[tuple[str, str], ...]
    sets: list[Consolidated]
    several: int
    _members: frozenset[str] = frozenset()

    def consolidates(self, facts: ExposureFacts) -> bool:
        return tracking_id(facts.key) in self._members

    def summary(self) -> ConsolidationSummary:
        groups = dict.fromkeys(self.named, (0, 0))
        for one in self.sets:
            consolidated, written = groups[one.host_group]
            groups[one.host_group] = (consolidated + len(one.members), written + 1)
        return ConsolidationSummary(groups=groups, several=self.several)


def plan_consolidation(
    exposures: Sequence[ExposureFacts],
    host_groups: Sequence[tuple[str, str]],
    disposition_of: Callable[[ExposureFacts], Disposition],
) -> Plan:
    """The sets of two or more records that share every discriminator; a set of one is left as its own record.

    TAP-IMPLEMENTS: req-fedramp-20x-vdr-grouping (derivation) — which records of a named host group are one record.

    Membership is decided over every record a document can hold, so one group has one id in all three documents; which
    of its members a period document shows is `write_consolidated`'s call.
    """
    sets: dict[str, list[tuple[ExposureFacts, Disposition]]] = defaultdict(list)
    found_of: dict[str, dict[str, Any]] = {}
    several = 0
    for facts in exposures:
        disp = disposition_of(facts)
        if disp.value in (SUPERSEDED, WITHDRAWN, FINDING_GONE):
            continue  # no record at all
        if len(facts.host_groups) > 1:
            several += 1
            continue
        found = discriminators(facts, disp)
        if found is None:
            continue
        tid = group_tracking_id(found)
        found_of[tid] = found
        sets[tid].append((facts, disp))
    kept = [
        Consolidated(
            tracking_id=tid,
            host_group=(found_of[tid]["host_group"]["host_group_type"], found_of[tid]["host_group"]["stable_id"]),
            disposition=found_of[tid]["disposition"],
            members=tuple(sorted(members, key=lambda m: tracking_id(m[0].key))),
        )
        for tid, members in sorted(sets.items())
        if len(members) > 1
    ]
    return Plan(
        named=tuple(sorted(set(host_groups))),
        sets=kept,
        several=several,
        _members=frozenset(tracking_id(facts.key) for one in kept for facts, _disp in one.members),
    )


def group_reductions(members: Sequence[ExposureFacts]) -> list[dict[str, Any]] | None:
    """`painReductionEvents` of a consolidated record; None when no member was ever rated.

    The group's rating at an instant is the highest of its members' ratings then, from each member's own history; an
    event is each time that highest fell. The reductions of the exposures a member replaced happened to this
    vulnerability too, so they are kept, each once, as a record that is not consolidated keeps them (Q264d).
    """
    changes: list[tuple[datetime, int, int]] = []
    for index, facts in enumerate(members):
        changes.extend((at, index, int(pain[1:])) for at, pain in facts.pain_versions if pain is not None)
    inherited = [
        event
        for facts in members
        for versions in facts.predecessor_pain_versions
        for event in (reductions(versions) or [])
    ]
    if not changes and not inherited:
        return None
    changes.sort(key=lambda change: change[0])
    events: list[dict[str, Any]] = []
    current: dict[int, int] = {}
    highest: int | None = None
    position = 0
    while position < len(changes):
        at = changes[position][0]
        while position < len(changes) and changes[position][0] == at:
            current[changes[position][1]] = changes[position][2]
            position += 1
        now = max(current.values())
        if highest is not None and now < highest:
            events.append({"reducedAt": instant(at), "rating": now})
        highest = now
    seen = {(event["reducedAt"], event["rating"]) for event in events}
    for event in inherited:
        if (event["reducedAt"], event["rating"]) not in seen:
            seen.add((event["reducedAt"], event["rating"]))
            events.append(event)
    return sorted(events, key=lambda event: (event["reducedAt"], event["rating"]))


def consolidated_detail(
    tid: str,
    members: Sequence[ExposureFacts],
    disposition: str,
    generated_at: datetime,
    tf: Timeframes,
    scheme: str,
    removals: list[Removal],
) -> dict[str, Any]:
    """`vulnerabilityDetail` for a set of members, from their facts and nothing else (`req-fedramp-20x-vdr-grouping`).

    It carries no field and no text that a record of one exposure lacks: nothing about the group, its hosts or their
    number (Q284c).
    """

    def clean(name: str, text: str) -> str:
        return scrub(tid, name, text, removals)

    sources = {facts.detection_source for facts in members}
    source = sources.pop() if len(sources) == 1 else members[0].key.get("finding_source", "")
    record: dict[str, Any] = {
        "providerTrackingId": tid,
        "detection": {
            "detectedAt": instant(min(facts.detected_at or facts.created_at for facts in members)),
            "detectionSource": clean("detection.detectionSource", source),
        },
        "vulnerabilityDescription": clean(
            "vulnerabilityDescription", min(vulnerability_description(facts) for facts in members)
        ),
    }
    ratings = [int(facts.pain[1:]) for facts in members if facts.pain is not None]
    if ratings:
        record["potentialAgencyImpact"] = clean("potentialAgencyImpact", f"N{max(ratings)} under scheme {scheme}")
    completed = [evaluation_completed_at(facts) for facts in members]
    if all(at is not None for at in completed):
        record["evaluationCompletedAt"] = instant(min(at for at in completed if at is not None))
    reachable = [facts.internet_reachable for facts in members if facts.internet_reachable is not None]
    if reachable:
        record["isInternetReachable"] = any(reachable)
    exploitable = [facts.likely_exploitable for facts in members if facts.likely_exploitable is not None]
    if exploitable:
        record["isLikelyExploitable"] = any(exploitable)
    if ratings and disposition != FALSE_POSITIVE:
        record["currentRating"] = max(ratings)
    events = group_reductions(members)
    if events is not None:
        record["painReductionEvents"] = events
    if disposition not in (FALSE_POSITIVE, REMEDIATED):
        # Overdue when any member is; among those, and else among all, the earliest deadline decides.
        judged = [overdue_with_deadline(facts, generated_at, tf) for facts in members]
        status, _due = min(
            judged,
            key=lambda one: (not one[0]["isOverdue"], one[1] is None, one[1] or generated_at, one[0]["explanation"]),
        )
        record["overdueStatus"] = {
            "isOverdue": status["isOverdue"],
            "explanation": clean("overdueStatus.explanation", status["explanation"]),
        }
    parts = sorted({part for facts in members for part in supplementary_parts(facts, scheme)})
    if parts:
        record["supplementaryRiskInformation"] = clean(
            "supplementaryRiskInformation", "; ".join(text for _place, text in parts)
        )
    if disposition in _FINAL_DISPOSITION:
        record["finalDisposition"] = _FINAL_DISPOSITION[disposition]
    return record


def write_consolidated(
    plan: Plan,
    *,
    vdt_rows: list[dict[str, Any]],
    avi_rows: list[dict[str, Any]],
    active_all: list[dict[str, Any]],
    accepted_all: list[dict[str, Any]],
    periods: Mapping[str, tuple[datetime, datetime]],
    generated_at: datetime,
    tf: Timeframes,
    scheme: str,
    removals: list[Removal],
    warnings: list[str],
) -> None:
    """Add each planned set's record to the arrays its members belong in, then order every array by id.

    The historical document shows a set's record built from all its members. A period document shows it built from
    the members that belong in that period: all of them for a record still live, and for a `Remediated` or
    `False Positive` record the members whose disposition changed inside the period, none meaning no record there.
    """
    for one in plan.sets:
        everyone = [facts for facts, _disp in one.members]
        whole = consolidated_detail(one.tracking_id, everyone, one.disposition, generated_at, tf, scheme, removals)
        if one.disposition == ACCEPTED:
            first, first_disp = one.members[0]
            rationale, empty = acceptance_rationale(first, first_disp, tf, removals, tid=one.tracking_id)
            if empty:
                warnings.append(f"{one.tracking_id}: accepting exception recorded with no rationale")
            entry = {"vulnerabilityDetail": whole, "acceptanceRationale": rationale}
            accepted_all.append(entry)
            avi_rows.append(entry)  # an accepted record is live: it is in every period
            continue
        active_all.append(whole)
        inside = [facts for facts, disp in one.members if in_period(disp, *periods["vdt"])]
        if len(inside) == len(everyone):
            vdt_rows.append(whole)
        elif inside:
            # The same id, from the members this period holds. A cut is reported once per record and field.
            again: list[Removal] = []
            vdt_rows.append(
                consolidated_detail(one.tracking_id, inside, one.disposition, generated_at, tf, scheme, again)
            )
            removals.extend(cut for cut in again if cut not in removals)
    for rows in (vdt_rows, active_all):
        rows.sort(key=lambda record: record["providerTrackingId"])
    for entries in (avi_rows, accepted_all):
        entries.sort(key=lambda entry: entry["vulnerabilityDetail"]["providerTrackingId"])
