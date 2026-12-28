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

Pure reads: nothing here writes.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from functools import cached_property
from typing import Any

SUPERSEDED_EDGE = "SUPERSEDED_BY_EXPOSURE__fedramp_20x_vdr"
_EXPOSES = "EXPOSES_COMPLIANCE_FINDING__fedramp_20x_vdr"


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

    The one call for a reader of current state, such as an emitter: an exposure in this mapping is not remediated and is
    sent as nothing; its finding is reported under the successors. A closed exposure with no edge is judged from history,
    so the caller's actor needs `grid.read_history`.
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
    for old, new in judge_from_history(closed - set(marks), db_alias=db_alias).items():
        out[old] = frozenset(new)
    return out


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
