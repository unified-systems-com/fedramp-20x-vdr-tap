"""Superseded exposures: closed because they were replaced, never because anything was fixed.

An exposure is **superseded** when, at the moment it closed, at least one of its findings was still open and another
open exposure exposed that finding (`req-fedramp-20x-vdr-supersession`; George, Q263 and Q264, 2026-12-18; Issue# 128 -
fedramp-20x-vdr-tap). That happens when a part of its key changes for a finding that is still open (the component, the
owner or the container), and when a container stops while another runs the same image. Nothing was remediated, so no
reader may call it remediated.

The fact is stored as a `SUPERSEDED_BY_EXPOSURE` edge from the closed exposure to each exposure that replaced it. The
exposure collector is its only writer, and writes it with the close. Every reader asks this module, so the report and an emitter judge alike:

- `read_supersession` reads the edges; `Supersession.of` gives an exposure's direct successors and
  `Supersession.predecessors` everything an exposure replaced, through a chain of any length;
- `superseded_exposures` is the one call for a reader of current state (an emitter);
- `judge_from_history` is the judgement, made at read time, for an exposure closed before the edge existed.

Two neighbours of that rule are judged here too, so the report and an emitter read them alike:

- **the finding is gone** (`req-fedramp-20x-vdr-supersession-9`; George, Q456; Issue# 130 - fedramp-20x-vdr-tap): an
  exposure also closes when its findings are deleted, or lose their vulnerability. Nothing replaced it and nothing was
  fixed, so it is not remediated either. `finding_gone` is the rule, and `FINDING_DELETED` and `FINDING_UNLINKED`
  are its reasons;
  `finding_gone_exposures` is the one call for a reader of current state;
- **the clock is carried** (`req-fedramp-20x-vdr-supersession-10`; George, Q457; Issue# 131 - fedramp-20x-vdr-tap): a
  finding can move between two open exposures with no close, so nothing is superseded. `held_before` says which
  exposures held an exposure's current findings before it did; only the time their evaluation was complete is taken.
  `holder_carries_clock` is the one place that says which of them count.

Everything a successor or a receiving exposure takes from another (the time, and for a successor the reductions and
the citation) is taken **only on the same runner** (George, Q467 and Q469): the same container when the exposure has
one, otherwise its one host. `runner_of` names an exposure's runner and `same_runner` is the one place that compares
two. The `SUPERSEDED_BY_EXPOSURE` edge itself is not scoped: a container that stops while another runs the image is
still superseded, never remediated; the other container's exposure takes nothing from it.

Pure reads: nothing here writes.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from functools import cached_property
from typing import Any

SUPERSEDED_EDGE = "SUPERSEDED_BY_EXPOSURE__fedramp_20x_vdr"
_EXPOSES = "EXPOSES_COMPLIANCE_FINDING__fedramp_20x_vdr"
_CONCERNS = "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core"

#: Why a closed exposure whose finding is gone closed (`req-fedramp-20x-vdr-supersession-9`). The report lists each such
#: exposure under one of these, and an emitter reads the same two values from `finding_gone_exposures`.
#: Every finding the exposure had has been deleted: it has no `EXPOSES_COMPLIANCE_FINDING` edge to a finding.
FINDING_DELETED = "finding_deleted"
#: A finding of the exposure was still `open` when the exposure closed, and concerned no vulnerability at that closing.
FINDING_UNLINKED = "finding_unlinked"
FINDING_GONE_REASONS: tuple[str, ...] = (FINDING_DELETED, FINDING_UNLINKED)


@dataclass(frozen=True)
class Supersession:
    """The `SUPERSEDED_BY_EXPOSURE` edges read: `{superseded exposure id: its direct successors' ids}`.

    An edge says the exposure was superseded when it last closed. A reader applies it only to an exposure that reads
    closed at the reader's instant: the collector removes the edges of an exposure that reopens.
    """

    successors: Mapping[str, frozenset[str]]

    def of(self, exposure_id: str) -> frozenset[str]:
        """The exposures that directly replaced `exposure_id`; empty when it was not superseded."""
        return self.successors.get(str(exposure_id), frozenset())

    @cached_property
    def _replaced_by(self) -> dict[str, set[str]]:
        back: dict[str, set[str]] = defaultdict(set)
        for old, new in self.successors.items():
            for successor in new:
                back[successor].add(old)
        return back

    def predecessors(self, exposure_id: str) -> frozenset[str]:
        """Every exposure `exposure_id` replaced, directly or through a chain; never `exposure_id` itself."""
        start = str(exposure_id)
        seen: set[str] = set()
        todo = [start]
        while todo:
            for old in self._replaced_by.get(todo.pop(), ()):
                if old != start and old not in seen:
                    seen.add(old)
                    todo.append(old)
        return frozenset(seen)


def read_supersession(*, db_alias: str, as_of: datetime | None = None) -> Supersession:
    """Every live `SUPERSEDED_BY_EXPOSURE` edge. There is one per replaced exposure and successor, so the read is small.

    With `as_of`, an edge made after it is left out. The collector writes the edge with the close it describes, so an
    edge made after an instant describes a later close than the one a reader of that instant sees
    (`req-fedramp-20x-vdr-mapping-15`).
    """
    from tap_grid.gryphon import read_scope
    from tap_grid.models import Entity

    rows = [
        (str(edge), str(old), str(new))
        for edge, old, new in read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias=db_alias)
        .filter(edge_type=SUPERSEDED_EDGE)
        .values_list("entity_id", "from_entity_id", "to_entity_id")
    ]
    late: set[str] = set()
    if as_of is not None and rows:
        late = {
            str(pk)
            for pk in Entity.objects.using(db_alias)
            .filter(pk__in=[edge for edge, _old, _new in rows], created_at__gt=as_of)
            .values_list("pk", flat=True)
        }
    found: dict[str, set[str]] = defaultdict(set)
    for edge, old, new in rows:
        if edge not in late:
            found[old].add(new)
    return Supersession({old: frozenset(new) for old, new in found.items()})


def superseded_exposures(*, db_alias: str) -> dict[str, frozenset[str]]:
    """`{exposure id: successor ids}` for every exposure that is `closed` now and superseded.

    The call for a reader of current state, such as an emitter: an exposure in this mapping is not remediated; its
    finding is reported under the successors. A closed exposure with no edge is judged from history, so the caller's
    actor needs `grid.read_history`.

    It does not list an exposure whose finding left with no fix (`finding_gone_exposures`), which is not remediated
    either. A reader that treats "closed and not in this mapping" as fixed must consult both.
    """
    from tap_grid.gryphon import read_scope

    from .models.vdr_exposure import VdrExposure

    marks = read_supersession(db_alias=db_alias).successors
    closed = {
        str(pk)
        for pk in read_scope.node_relation(read_scope.DEFAULT_SCOPE, VdrExposure, db_alias=db_alias)
        .filter(status="closed")
        .values_list("entity_id", flat=True)
    }
    out = {old: new for old, new in marks.items() if old in closed}
    # History cannot see whether a finding still concerned a vulnerability, so it is not asked about an exposure whose
    # finding is gone: two exposures of one unlinked finding close in one run, and the first would read as replaced
    # by the second (`req-fedramp-20x-vdr-supersession-9`). A mark the collector wrote stands.
    gone = finding_gone_exposures(db_alias=db_alias, closed=closed - set(marks))
    for old, new in judge_from_history(closed - set(marks) - set(gone), db_alias=db_alias).items():
        out[old] = frozenset(new)
    return out


def finding_gone(findings: Mapping[str, tuple[Any, bool]]) -> str | None:
    """Why a closed exposure's finding is gone, or None when it is not (`req-fedramp-20x-vdr-supersession-9`).

    `findings` is every finding the exposure has an `EXPOSES_COMPLIANCE_FINDING` edge to at the reader's instant, each
    `(its status when the exposure last closed, whether it concerned a vulnerability at that closing)`. A deleted
    finding takes its edges with it, so it is not among them. The caller asks only about an exposure that reads
    `closed` at its instant; the rule looks at nothing else.

    - No finding: `FINDING_DELETED`. Every finding the exposure had was deleted.
    - A finding that read `open` when the exposure closed and concerned no vulnerability then: `FINDING_UNLINKED`.
      The exposure collector closes an exposure only once every finding of it has left the open, vulnerability-linked
      set, so that finding left by losing its vulnerability.
    - Otherwise None: every finding had left `open` (resolved, or withdrawn) by the time the exposure closed, or was
      still open and linked then (the exposure closed for another reason). The exposure reads as it did:
      remediated, or withdrawn.

    Both facts are of the closing, so the answer never changes afterwards: an exposure that closed while its finding
    was open and linked stays as it reads, even when the link is removed later, and one that closed
    `FINDING_UNLINKED` stays so when its finding is later fixed or linked again.

    **A mixed exposure** follows the rule a withdrawn one does: the finding that left last decides. A finding still
    `open` at the close is the last to leave, so one such finding that had lost its vulnerability makes the exposure
    `FINDING_UNLINKED`, whatever the others did. A deleted finding is no longer one of the exposure's findings and
    decides nothing: the findings that remain decide, and only when none remains is the exposure `FINDING_DELETED`.
    """
    if not findings:
        return FINDING_DELETED
    for status_at_close, linked_at_close in findings.values():
        if status_at_close == "open" and not linked_at_close:
            return FINDING_UNLINKED
    return None


def finding_gone_exposures(*, db_alias: str, closed: Collection[str] | None = None) -> dict[str, str]:
    """`{exposure id: FINDING_DELETED or FINDING_UNLINKED}` for every exposure `closed` now whose finding is gone.

    The one call for a reader of current state, such as an emitter, beside `superseded_exposures`: an exposure in this
    mapping is not remediated. Its finding left the grid, or lost its vulnerability, with no fix
    (`req-fedramp-20x-vdr-supersession-9`). The report leaves it out of its three documents; what an emitter does with
    it is the emitter's own rule. An exposure in `superseded_exposures` too is superseded first, as in the report.
    `closed` narrows the read to those exposure ids; without it every closed exposure is read.

    Reads, for the closed exposures that still have a finding: their `status` history and their findings', one
    many-subject read each; the findings' vulnerability links now, one as-of listing; and one as-of listing more for
    each distinct closing instant of an exposure whose finding was open at the close and is not shown linked then by a
    link it still has (`report.grid.unlinked_at_close`). The caller's actor needs `grid.read_history`. A closed
    exposure whose history holds no version in which it became `closed` raises `report.grid.IncompleteHistory`.
    """
    from django.utils import timezone

    from tap_grid.gryphon import read_scope

    from .models.vdr_exposure import VdrExposure
    from .report.grid import (
        IncompleteHistory,
        _latest_into,
        _value_at,
        grid_edges,
        grid_histories,
        unlinked_at_close,
    )

    scope = read_scope.DEFAULT_SCOPE
    if closed is None:
        closed = {
            str(pk)
            for pk in read_scope.node_relation(scope, VdrExposure, db_alias=db_alias)
            .filter(status="closed")
            .values_list("entity_id", flat=True)
        }
    wanted = sorted({str(x) for x in closed})
    if not wanted:
        return {}
    findings_of: dict[str, set[str]] = defaultdict(set)
    for exposure, finding in (
        read_scope.edge_relation(scope, db_alias=db_alias)
        .filter(edge_type=_EXPOSES, from_entity_id__in=wanted)
        .values_list("from_entity_id", "to_entity_id")
    ):
        findings_of[str(exposure)].add(str(finding))
    out = {exposure: FINDING_DELETED for exposure in wanted if exposure not in findings_of}
    if not findings_of:
        return out
    now = timezone.now()
    exposure_history = grid_histories(findings_of, ["status"])
    finding_history = grid_histories({f for fs in findings_of.values() for f in fs}, ["status"])
    closed_at: dict[str, datetime] = {}
    status_at_close: dict[str, dict[str, Any]] = {}
    for exposure, fs in findings_of.items():
        entered = _latest_into(exposure_history.get(exposure, []), "status", {"closed"})
        if entered is None:
            # It reads closed, so a complete history holds the version in which it became so: its first, if it
            # was made closed.
            raise IncompleteHistory([exposure])
        closed_at[exposure] = entered
        status_at_close[exposure] = {
            f: _value_at([v for v in finding_history.get(f, []) if v[0] <= closed_at[exposure]], "status", None)
            for f in fs
        }
    asked: dict[str, set[datetime]] = defaultdict(set)
    for exposure, statuses in status_at_close.items():
        for f, status in statuses.items():
            if status == "open":
                asked[f].add(closed_at[exposure])
    linked_since: dict[str, list[datetime]] = defaultdict(list)
    for edge in grid_edges([_CONCERNS], now, sources=asked):
        if edge.target_present is not False:
            linked_since[str(edge.from_entity_id)].append(edge.recorded_at)
    unlinked = unlinked_at_close(asked, linked_since)
    for exposure, statuses in sorted(status_at_close.items()):
        reason = finding_gone(
            {f: (status, (f, closed_at[exposure]) not in unlinked) for f, status in statuses.items()}
        )
        if reason is not None:
            out[exposure] = reason
    return out


#: Where an exposure's finding was found: `("container", id)` or `("host", id)`.
Runner = tuple[str, str]


def runner_of(levels: Mapping[str, Collection[str]]) -> Runner | None:
    """The runner of an exposure, from its `analysis.exposure_targets` levels (George, Q469): its container when it
    has one, otherwise its one host. A host owner and a program owner on one host have the same host there, so they
    are one runner. `None` when no one runner can be named: more than one container, or no container and not exactly
    one host (no owner, or a program that runs on several hosts)."""
    containers, hosts = sorted(levels.get("container", ())), sorted(levels.get("host", ()))
    if containers:
        return ("container", containers[0]) if len(containers) == 1 else None
    return ("host", hosts[0]) if len(hosts) == 1 else None


def same_runner(one: Runner | None, other: Runner | None) -> bool:
    """THE ONE PLACE that decides whether one exposure may take anything from another: a clock carried from an earlier
    holder (`req-fedramp-20x-vdr-supersession-10`), or a successor's anchor, reductions and citation
    (`-supersession-5`, `-6`, `-7`). Only on the same runner (George, Q467: a clock belongs to where the finding was
    found, never to a finding anywhere on the grid). An exposure whose runner cannot be named takes nothing and gives
    nothing: two such exposures are not one runner."""
    return one is not None and one == other


def scoped_to_runner(supersession: Supersession, on_one_runner: Callable[[str, str], bool]) -> Supersession:
    """`supersession` with only the edges whose two exposures are on one runner: the chain a successor takes its
    anchor, reductions and citation through. Whether an exposure is superseded at all is read from the unscoped one."""
    return Supersession(
        {old: frozenset(n for n in new if on_one_runner(old, n)) for old, new in supersession.successors.items()}
    )


def holder_carries_clock(was_open_when_received: bool) -> bool:
    """THE ONE PLACE that decides which earlier holder of a finding gives its evaluation time to the exposure that
    holds the finding now (`req-fedramp-20x-vdr-supersession-10`, Q457).

    `was_open_when_received` says whether the earlier holder read `open` at the moment the receiving exposure's
    `EXPOSES_COMPLIANCE_FINDING` edge was made.

    The rule today: **only a holder that was open then carries its clock.** An exposure remediated, or closed any
    other way, before the receiving edge was made gives nothing, so a finding that reappears under a new exposure a
    year after the old one was fixed does not inherit the year-old anchor.

    George confirmed the rule (Q467): the carry is from a previously open finding, on the same runner. The runner
    is `same_runner`'s to decide, not this function's. The carry from a superseded predecessor
    (`req-fedramp-20x-vdr-supersession-6`) does not pass through here.
    """
    return was_open_when_received


def held_before(
    current: Iterable[tuple[str, str, datetime]],
    former: Iterable[tuple[str, str, datetime]] = (),
    *,
    was_open: Callable[[str, datetime], bool],
    on_one_runner: Callable[[str, str], bool],
) -> dict[str, frozenset[str]]:
    """`{exposure id: the exposures that held one of its current findings before it did, and carry their clock}` (Q457).

    `req-fedramp-20x-vdr-supersession-10`.
    `current` is every `EXPOSES_COMPLIANCE_FINDING` edge at the reader's instant and `former` every such edge found
    removed by then, each `(exposure id, finding id, when the edge was made)`. An exposure held a finding before
    another when its edge to that finding was made earlier, whether or not it still holds it. So a finding that moved
    from one open exposure to another, with neither closing, still names the exposure it left, and a chain of moves
    names every exposure on it. `was_open(exposure id, instant)` says whether an exposure read `open` at an instant;
    it is asked of each earlier holder at the time the receiving edge was made, and `holder_carries_clock` decides
    from the answer whether that holder counts. `on_one_runner(exposure id, exposure id)` says whether two exposures
    are on one runner (`same_runner`): a holder on another runner never counts, so a second container that starts an
    image does not take the first container's clock. An exposure with no such holder is absent.

    Only a time is taken from what this returns: the caller gives an exposure the earliest completed evaluation among
    itself and these. No rating, LEV or IRV is ever carried (Q457).
    """
    current = list(current)
    holders: dict[str, dict[str, datetime]] = defaultdict(dict)
    for exposure, finding, since in (*current, *former):
        known = holders[str(finding)].get(str(exposure))
        if known is None or since < known:
            holders[str(finding)][str(exposure)] = since
    out: dict[str, set[str]] = defaultdict(set)
    for exposure, finding, since in current:
        for other, other_since in holders[str(finding)].items():
            if other == str(exposure) or other_since >= since or not on_one_runner(str(exposure), other):
                continue
            if holder_carries_clock(was_open(other, since)):
                out[str(exposure)].add(other)
    return {exposure: frozenset(others) for exposure, others in out.items()}


def judge_from_history(
    candidates: Iterable[str],
    *,
    db_alias: str,
    exposure_history: Mapping[str, list[tuple[datetime, dict[str, Any]]]] | None = None,
    finding_history: Mapping[str, list[tuple[datetime, dict[str, Any]]]] | None = None,
) -> dict[str, set[str]]:
    """`{exposure id: successor ids}` for each closed exposure among `candidates` that history shows was superseded.

    The judgement for an exposure closed before the edge existed, or by a run that could not write it. It is made when
    the exposure is read, and nothing is stored: the exposure collector, the edge's only writer, may not read history.
    A caller that has already read the `status` histories (the report, cut at its instant) passes them in, and they are
    then read as given. For each candidate, at the time of its latest closing:
    one of its findings read `open`, and another exposure that has an `EXPOSES_COMPLIANCE_FINDING` edge to that finding
    read `open`. Those exposures are its successors. A candidate with no such finding and exposure is left out: it was
    remediated, or its finding was withdrawn.

    What it cannot see, because history does not hold it: an `EXPOSES_COMPLIANCE_FINDING` edge since removed (a finding
    that later moved on to a third exposure), and whether the finding still concerned a vulnerability at that time. It
    reads histories through `report.grid.grid_histories`, the plugin's one caller of core's history read, and raises its
    `IncompleteHistory` when a subject's history is not complete.
    """
    from tap_grid.gryphon import read_scope
    from tap_grid.models import Entity

    from .report.grid import _latest_into, _value_at, grid_histories

    wanted = sorted({str(c) for c in candidates})
    if not wanted:
        return {}
    edges = read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias=db_alias).filter(edge_type=_EXPOSES)
    findings_of: dict[str, set[str]] = defaultdict(set)
    for exposure, finding in edges.filter(from_entity_id__in=wanted).values_list("from_entity_id", "to_entity_id"):
        findings_of[str(exposure)].add(str(finding))
    shared = sorted({f for fs in findings_of.values() for f in fs})
    if not shared:
        return {}
    holders: dict[str, set[str]] = defaultdict(set)
    for exposure, finding in edges.filter(to_entity_id__in=shared).values_list("from_entity_id", "to_entity_id"):
        holders[str(finding)].add(str(exposure))
    # A successor existed when the candidate closed, and the closing was the candidate's last write or earlier, so an
    # exposure made after the candidate's last write is never one. This spares its history read.
    others = {y for hs in holders.values() for y in hs}
    stamps = {
        str(pk): (made, written)
        for pk, made, written in Entity.objects.using(db_alias)
        .filter(pk__in=sorted({*wanted, *others}))
        .values_list("pk", "created_at", "updated_at")
    }
    possible: dict[str, dict[str, set[str]]] = {}
    for exposure in wanted:
        if exposure not in stamps:
            continue
        last_write = stamps[exposure][1]
        by_finding = {
            f: {y for y in holders.get(f, ()) if y != exposure and y in stamps and stamps[y][0] <= last_write}
            for f in findings_of.get(exposure, ())
        }
        by_finding = {f: ys for f, ys in by_finding.items() if ys}
        if by_finding:
            possible[exposure] = by_finding
    if not possible:
        return {}
    if exposure_history is None:
        exposure_history = grid_histories(
            {*possible, *(y for by in possible.values() for ys in by.values() for y in ys)}, ["status"]
        )
    if finding_history is None:
        finding_history = grid_histories({f for by in possible.values() for f in by}, ["status"])

    out: dict[str, set[str]] = {}
    for exposure, by_finding in possible.items():
        closed_at = _latest_into(exposure_history.get(exposure, []), "status", {"closed"})
        if closed_at is None:
            continue
        for finding, exposures in by_finding.items():
            then = [v for v in finding_history.get(finding, []) if v[0] <= closed_at]
            if _value_at(then, "status", None) != "open":
                continue
            for other in exposures:
                was = [v for v in exposure_history.get(other, []) if v[0] <= closed_at]
                if _value_at(was, "status", None) == "open":
                    out.setdefault(exposure, set()).add(other)
    return out
