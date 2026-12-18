"""What analyzers concluded about an exposure's reachability and exploitability, resolved to one answer each.

`network_reachability` and `likely_exploitability` records (`req-fedramp-20x-vdr-reachability`, `-exploitability`) state
one analyzer's conclusion about one target: an exposure, a program, a container or a host. Any number of analyzers write
them, and this module resolves them per exposure (George, Q199, Q201, Q202):

1. Gather the live records whose one target is one of the exposure's targets (`exposure_targets`). A record with no live
   target edge, or with several, resolves for nothing (`analysis_problems` lists it). An exposure-level record lapses
   when the exposure last reopened after its `analyzed_at`; records at the other levels describe their target and do
   not lapse (Q201c).
2. Exploitability only: a record written by `kev_epss` (the plugin's `kev_epss_exploitability` action) is a fallback. It
   counts only when no record from any other analyzer covers the exposure at any level (Q202b).
3. The most specific level that has a record decides; less specific levels are not read.
4. At that level the value is `True` if any record says `True`: reachable, and likely exploitable, win among peers.
5. With no record the value is `None`, which every reader takes as the worst case (reachable, likely exploitable) and
   "not analyzed".

Reads go through `tap_grid.gryphon.read_scope` with the caller's `db_alias`, a fixed number of queries whatever the
exposure count, never one per exposure. Nothing here writes.

Spec: specs/spec-fedramp-20x-vdr-v0.md (req-fedramp-20x-vdr-reachability, -exploitability, -kev-epss).
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from tap_grid.gryphon import read_scope

from .models._analysis import (
    ANALYZES_CONTAINER,
    ANALYZES_EXPOSURE,
    ANALYZES_HOST,
    ANALYZES_PROGRAM,
    TARGET_EDGES,
)
from .models.likely_exploitability import LikelyExploitability
from .models.network_reachability import NetworkReachability
from .models.vdr_exposure import VdrExposure

OWNED_BY_PROGRAM = "OWNED_BY_PROGRAM__fedramp_20x_vdr"
OWNED_BY_HOST = "OWNED_BY_HOST__fedramp_20x_vdr"
RUNS_IN_CONTAINER = "RUNS_IN_CONTAINER__fedramp_20x_vdr"
RUNS_PROGRAM = "RUNS_PROGRAM__computing_core"
HOST_TYPE = "computing_core__host"

#: The four levels, most specific first, and the edge that names a target at each (Q199b).
LEVELS: tuple[str, ...] = ("exposure", "program", "container", "host")
EDGE_OF_LEVEL: dict[str, str] = {
    "exposure": ANALYZES_EXPOSURE,
    "program": ANALYZES_PROGRAM,
    "container": ANALYZES_CONTAINER,
    "host": ANALYZES_HOST,
}
LEVEL_OF_EDGE: dict[str, str] = {edge: level for level, edge in EDGE_OF_LEVEL.items()}

#: The analyzer name the `kev_epss_exploitability` action writes under; its records are the fallback (Q202b).
KEV_EPSS_ANALYZER = "kev_epss"


@dataclass(frozen=True)
class Resolution:
    """One exposure's resolved answer: ``value`` (``None`` = not analyzed, read as the worst case), the ``level`` that
    decided it, the ids and analyzers of the records read at that level (empty when ``value`` is ``None``), and the
    latest ``analyzed_at`` among them."""

    value: bool | None
    level: str | None
    record_ids: tuple[str, ...]
    analyzers: tuple[str, ...]
    analyzed_at: datetime | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "level": self.level,
            "record_ids": list(self.record_ids),
            "analyzers": list(self.analyzers),
        }


UNANALYZED = Resolution(None, None, (), (), None)


def exposure_targets(
    exposure_ids: Iterable[str], *, db_alias: str = "default", as_of: datetime | None = None
) -> dict[str, dict[str, set[str]]]:
    """`{exposure_id: {level: {target id}}}` from the exposure's own edges, for every live exposure asked for.

    Level ``exposure`` is the exposure; ``program`` its `OWNED_BY_PROGRAM` target; ``container`` its
    `RUNS_IN_CONTAINER` target; ``host`` its `OWNED_BY_HOST` target or, for a program owner with no container, the host
    that runs the program (`<host> RUNS_PROGRAM <program>`). A container's own host is not a level (D10, Backlog).
    """
    scope = read_scope.DEFAULT_SCOPE
    wanted = sorted({str(x) for x in exposure_ids})
    if not wanted:
        return {}
    live = {
        str(pk)
        for pk in read_scope.node_relation(scope, VdrExposure, db_alias=db_alias)
        .filter(entity_id__in=wanted)
        .values_list("entity_id", flat=True)
    }
    out: dict[str, dict[str, set[str]]] = {x: {level: set() for level in LEVELS} for x in sorted(live)}
    for x in out:
        out[x]["exposure"].add(x)
    if not out:
        return out
    edges = read_scope.edge_relation(scope, db_alias=db_alias)
    level_of = {OWNED_BY_PROGRAM: "program", RUNS_IN_CONTAINER: "container", OWNED_BY_HOST: "host"}
    owned = list(
        edges.filter(edge_type__in=list(level_of), from_entity_id__in=sorted(out)).values_list(
            "entity_id", "from_entity_id", "to_entity_id", "edge_type"
        )
    )
    # As of an instant, an edge made after it does not exist yet, so it cannot attach an older record (-mapping-15).
    late = changed_after([str(e) for e, *_ in owned], as_of, db_alias=db_alias) if as_of else set()
    for edge_id, x, target, edge_type in owned:
        if str(edge_id) not in late:
            out[str(x)][level_of[edge_type]].add(str(target))
    # A program owner with no container: its host is the host that runs the program (reach-17).
    bare = {x: t["program"] for x, t in out.items() if t["program"] and not t["container"]}
    programs = sorted({p for ps in bare.values() for p in ps})
    if programs:
        runners: dict[str, set[str]] = defaultdict(set)
        running = list(
            edges.filter(edge_type=RUNS_PROGRAM, to_entity_id__in=programs).values_list(
                "entity_id", "from_entity_id", "to_entity_id"
            )
        )
        late = changed_after([str(e) for e, *_ in running], as_of, db_alias=db_alias) if as_of else set()
        for edge_id, runner, program in running:
            if str(edge_id) not in late:
                runners[str(program)].add(str(runner))
        candidates = sorted({r for rs in runners.values() for r in rs})
        hosts = (
            {
                str(pk)
                for pk in read_scope.node_relation(scope, None, db_alias=db_alias)
                .filter(pk__in=candidates, entity_type=HOST_TYPE)
                .values_list("pk", flat=True)
            }
            if candidates
            else set()
        )
        for x, ps in bare.items():
            for p in ps:
                out[x]["host"] |= runners.get(p, set()) & hosts
    return out


def changed_after(ids: Iterable[str], as_of: datetime, *, db_alias: str) -> set[str]:
    """The ids among ``ids`` whose entity was created, or last written, after ``as_of``.

    A reader that must answer as of an instant leaves these out: what such a row said at the instant is not on the
    row any more, so it reads as absent, the worst case, never as its later value.
    """
    from django.db.models import Q

    from tap_grid.models import Entity

    wanted = sorted(set(ids))
    if not wanted:
        return set()
    return {
        str(pk)
        for pk in Entity.objects.using(db_alias)
        .filter(Q(created_at__gt=as_of) | Q(updated_at__gt=as_of), pk__in=wanted)
        .values_list("pk", flat=True)
    }


def _records(
    model: type, targets: dict[str, dict[str, set[str]]], *, db_alias: str, as_of: datetime | None = None
) -> tuple[dict[str, Any], dict[str, list[tuple[str, str]]]]:
    """`(rows, named)`: the live records with exactly one live target edge that names one of the targets, by id, and
    `{target id: [(record id, level)]}`. With ``as_of``, a record or edge created or written after it, and a record
    whose ``analyzed_at`` is after it, is left out: a later write never makes an earlier answer better (`-mapping-15`)."""
    scope = read_scope.DEFAULT_SCOPE
    all_targets = sorted({t for levels in targets.values() for ts in levels.values() for t in ts})
    if not all_targets:
        return {}, {}
    edges = read_scope.edge_relation(scope, db_alias=db_alias)
    pointing: dict[str, list[tuple[str, str]]] = defaultdict(list)  # record id -> [(target, level)]
    found_edges = list(
        edges.filter(edge_type__in=list(TARGET_EDGES), to_entity_id__in=all_targets).values_list(
            "entity_id", "from_entity_id", "to_entity_id", "edge_type"
        )
    )
    later = changed_after([str(e) for e, *_ in found_edges], as_of, db_alias=db_alias) if as_of else set()
    for edge_id, record, target, edge_type in found_edges:
        if str(edge_id) not in later:
            pointing[str(record)].append((str(target), LEVEL_OF_EDGE[edge_type]))
    if not pointing:
        return {}, {}
    rows = {
        str(row.entity_id): row
        for row in read_scope.node_relation(scope, model, db_alias=db_alias).filter(entity_id__in=sorted(pointing))
    }
    if as_of is not None:
        made_later = changed_after(rows, as_of, db_alias=db_alias)
        rows = {r: row for r, row in rows.items() if r not in made_later and row.analyzed_at <= as_of}
    if not rows:
        return {}, {}
    # One target per record (Q201d): count every live target edge of the candidates, wherever it points.
    count: dict[str, int] = defaultdict(int)
    all_edges = list(
        edges.filter(edge_type__in=list(TARGET_EDGES), from_entity_id__in=sorted(rows)).values_list(
            "entity_id", "from_entity_id"
        )
    )
    later = changed_after([str(e) for e, _r in all_edges], as_of, db_alias=db_alias) if as_of else set()
    for edge_id, record in all_edges:
        if str(edge_id) not in later:
            count[str(record)] += 1
    named: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for record_id in sorted(rows):
        if count[record_id] != 1:
            continue  # zero or several targets: resolves for nothing (the check lists it)
        (target, level) = pointing[record_id][0]
        named[target].append((record_id, level))
    return rows, named


def _resolve(
    model: type,
    flag: str,
    exposure_ids: Iterable[str],
    *,
    db_alias: str,
    fallback: str | None,
    as_of: datetime | None = None,
    opened_at: Mapping[str, datetime | None] | None = None,
) -> dict[str, Resolution]:
    wanted = sorted({str(x) for x in exposure_ids})
    out: dict[str, Resolution] = dict.fromkeys(wanted, UNANALYZED)
    if not wanted:
        return out
    targets = exposure_targets(wanted, db_alias=db_alias, as_of=as_of)
    rows, named = _records(model, targets, db_alias=db_alias, as_of=as_of)
    if not rows:
        return out
    if opened_at is None:
        opened_at = {
            str(pk): when
            for pk, when in read_scope.node_relation(read_scope.DEFAULT_SCOPE, VdrExposure, db_alias=db_alias)
            .filter(entity_id__in=sorted(targets))
            .values_list("entity_id", "opened_at")
        }
    for exposure_id, levels in targets.items():
        found: list[tuple[str, str]] = []  # (level, record id)
        for level in LEVELS:
            for target in levels[level]:
                for record_id, record_level in named.get(target, ()):
                    if record_level != level:
                        continue  # a record names its target by its level's edge; another level's edge is not this one
                    row = rows[record_id]
                    if level == "exposure":
                        opened = opened_at.get(exposure_id)
                        if opened is None or row.analyzed_at < opened:
                            continue  # made before the exposure last opened: about an earlier exposure (Q201c)
                    found.append((level, record_id))
        if fallback is not None and any(rows[r].analyzer != fallback for _l, r in found):
            found = [(level, r) for level, r in found if rows[r].analyzer != fallback]  # Q202b
        if not found:
            continue
        deciding = next(level for level in LEVELS if any(lv == level for lv, _r in found))
        at = sorted({r for lv, r in found if lv == deciding})
        out[exposure_id] = Resolution(
            value=any(bool(getattr(rows[r], flag)) for r in at),
            level=deciding,
            record_ids=tuple(at),
            analyzers=tuple(sorted({rows[r].analyzer for r in at})),
            analyzed_at=max(rows[r].analyzed_at for r in at),
        )
    return out


def resolve_reachability(
    exposure_ids: Iterable[str],
    *,
    db_alias: str = "default",
    as_of: datetime | None = None,
    opened_at: Mapping[str, datetime | None] | None = None,
) -> dict[str, Resolution]:
    """`{exposure_id: Resolution}` of `network_reachability` for every exposure asked for (`req-fedramp-20x-vdr-reachability`).

    ``as_of`` reads as of that instant: what was created or analyzed after it is left out, so a later record never
    changes an earlier report (`req-fedramp-20x-vdr-mapping-15`). A record re-sent after it is left out too, which
    reads as not analyzed, the worst case. ``opened_at`` gives each exposure's ``opened_at`` as the caller read it (the
    report: as of its instant); without it the live value is read.

    req-fedramp-20x-vdr-reachability-3
    """
    return _resolve(
        NetworkReachability, "reachable", exposure_ids, db_alias=db_alias, fallback=None, as_of=as_of, opened_at=opened_at
    )


def resolve_exploitability(
    exposure_ids: Iterable[str],
    *,
    db_alias: str = "default",
    as_of: datetime | None = None,
    opened_at: Mapping[str, datetime | None] | None = None,
) -> dict[str, Resolution]:
    """`{exposure_id: Resolution}` of `likely_exploitability`, with `kev_epss` records read only when no other
    analyzer's record covers the exposure at any level (`req-fedramp-20x-vdr-exploitability`, Q202b). ``as_of`` and
    ``opened_at`` as for `resolve_reachability`.

    req-fedramp-20x-vdr-exploitability-2
    """
    return _resolve(
        LikelyExploitability,
        "likely_exploitable",
        exposure_ids,
        db_alias=db_alias,
        fallback=KEV_EPSS_ANALYZER,
        as_of=as_of,
        opened_at=opened_at,
    )


def factor_sources(exposure_ids: Iterable[str], *, scheme: str, db_alias: str = "default") -> dict[str, dict[str, Any]]:
    """What decides each factor of each exposure under ``scheme``: `{exposure_id: {factor: {value, basis, level,
    record_ids, analyzers, evaluation_id}}}`.

    ``internet_reachable`` and ``likely_exploitable`` come from the resolutions (basis ``record``, or ``None`` when no
    record covers the exposure); ``pain`` from the scheme's method backing (basis ``method``, or ``None``), with the
    scheme's evaluation of the exposure as ``evaluation_id`` (``None`` when it has none).
    """
    from .evaluations import EVALUATES_EDGE, backed_pain
    from .models.vdr_evaluation import VdrEvaluation

    wanted = sorted({str(x) for x in exposure_ids})
    reach = resolve_reachability(wanted, db_alias=db_alias)
    exploit = resolve_exploitability(wanted, db_alias=db_alias)
    backed = backed_pain(wanted, scheme=scheme, db_alias=db_alias)
    scope = read_scope.DEFAULT_SCOPE
    evaluation_of: dict[str, str] = {}
    pairs = list(
        read_scope.edge_relation(scope, db_alias=db_alias)
        .filter(edge_type=EVALUATES_EDGE, to_entity_id__in=wanted)
        .values_list("from_entity_id", "to_entity_id")
    )
    if pairs:
        of_scheme = {
            str(pk)
            for pk in read_scope.node_relation(scope, VdrEvaluation, db_alias=db_alias)
            .filter(entity_id__in=sorted({str(e) for e, _x in pairs}), scheme=scheme)
            .values_list("entity_id", flat=True)
        }
        for evaluation, exposure in sorted((str(e), str(x)) for e, x in pairs):
            if evaluation in of_scheme:
                evaluation_of.setdefault(exposure, evaluation)
    out: dict[str, dict[str, Any]] = {}
    for x in wanted:
        flags = {"internet_reachable": reach[x], "likely_exploitable": exploit[x]}
        row: dict[str, Any] = {
            factor: {
                **resolution.as_dict(),
                "basis": "record" if resolution.value is not None else None,
                "evaluation_id": None,
            }
            for factor, resolution in flags.items()
        }
        pain = backed.get(x)
        row["pain"] = {
            "value": pain,
            "basis": "method" if pain is not None else None,
            "level": None,
            "record_ids": [],
            "analyzers": [],
            "evaluation_id": evaluation_of.get(x),
        }
        out[x] = row
    return out


def analysis_problems(*, db_alias: str = "default") -> list[dict[str, Any]]:
    """Every live analysis record that names no live target, or several (`req-fedramp-20x-vdr-reachability-8`).

    One row per record: ``record_id``, ``entity_type``, ``analyzer``, ``analyzer_key``, ``targets`` (the live target
    edge count) and ``problem`` (``no_target`` or ``several_targets``). Each resolves for nothing. Writes nothing.
    """
    scope = read_scope.DEFAULT_SCOPE
    count: dict[str, int] = defaultdict(int)
    for record in (
        read_scope.edge_relation(scope, db_alias=db_alias)
        .filter(edge_type__in=list(TARGET_EDGES))
        .values_list("from_entity_id", flat=True)
    ):
        count[str(record)] += 1
    out: list[dict[str, Any]] = []
    for model in (NetworkReachability, LikelyExploitability):
        for record_id, analyzer, analyzer_key in read_scope.node_relation(scope, model, db_alias=db_alias).values_list(
            "entity_id", "analyzer", "analyzer_key"
        ):
            n = count.get(str(record_id), 0)
            if n == 1:
                continue
            out.append(
                {
                    "record_id": str(record_id),
                    "entity_type": model.ENTITY_TYPE,
                    "analyzer": analyzer,
                    "analyzer_key": analyzer_key,
                    "targets": n,
                    "problem": "no_target" if n == 0 else "several_targets",
                }
            )
    return sorted(out, key=lambda r: (r["entity_type"], r["analyzer"], r["analyzer_key"], r["record_id"]))


def vdr_analysis_check(search: Any, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """The `module` Search runner over `analysis_problems`: the analysis records that resolve for nothing.

    req-fedramp-20x-vdr-reachability-8
    """
    unknown = sorted(set(inputs or {}))
    if unknown:
        raise ValueError(f"unknown input {', '.join(unknown)}")
    rows = analysis_problems(db_alias=db_alias)
    return {"nodes": [], "edges": [], "rows": rows, "info": {"row_count": len(rows)}, "warnings": {}}
