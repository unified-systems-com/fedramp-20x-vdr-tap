"""The report action's grid read: exposures and what they reach, reduced to `ExposureFacts` (req-fedramp-20x-vdr-mapping).

Everything is read through `tap_grid.gryphon.read_scope` with the caller's `db_alias`, on the run's own thread
(`req-tap-cares-collector-parallel` rule 14). Every history read goes through `grid_histories`, the plugin's only
caller of `tap_grid.history.timelines` (`req-fedramp-20x-vdr-report-action-6`): one many-subject read per call.
What existed at an instant and is retired now is listed by `grid_edges` and `_findings_at`, the plugin's only
callers of core's as-of listings (`tap_grid.history.edges_as_of` and `nodes_as_of`, `req-grid-history-as-of`).
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import datetime
from types import SimpleNamespace
from typing import Any, NamedTuple

from ..analysis import changed_after, resolve_exploitability, resolve_reachability
from ..deadlines import acceptance_hours, deadline_hours, evaluation_hours
from ..evaluations import backed_pain
from ..supersession import (
    FINDING_DELETED,
    Runner,
    Supersession,
    finding_gone,
    held_before,
    judge_from_history,
    read_supersession,
    runner_of,
    same_runner,
    scoped_to_runner,
)
from .records import ExceptionFacts, ExposureFacts, Timeframes, tracking_id

EXPOSURE_TYPE = "fedramp_20x_vdr__vdr_exposure"
FINDING_TYPE = "compliance_core__compliance_finding"
VULNERABILITY_TYPE = "compliance_core__compliance_vulnerability"
EVALUATION_TYPE = "fedramp_20x_vdr__vdr_evaluation"
EXPOSES = "EXPOSES_COMPLIANCE_FINDING__fedramp_20x_vdr"
EVALUATES = "EVALUATES_EXPOSURE__fedramp_20x_vdr"
CONCERNS = "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core"
DETECTS = "DETECTS_COMPLIANCE_FINDING__compliance_core"
SCOPED_TO = "SCOPED_TO_COMPLIANCE_VEX_PRODUCT__compliance_core"
ASSESSES = "ASSESSES_COMPLIANCE_VULNERABILITY__compliance_core"
MEMBER_OF_HOST_GROUP = "MEMBER_OF_HOST_GROUP__computing_core"

#: The fields the report cites from each record it describes, read as of `generated_at` from history.
FINDING_FIELDS = ("status", "withdrawal_reason", "name", "source", "first_detected_at")
VULNERABILITY_FIELDS = ("vuln_id", "title", "aliases", "kev", "kev_added", "kev_due_date", "epss_score", "epss_date")
STATEMENT_FIELDS = ("state", "source", "source_key", "author", "status", "justification", "action_statement", "stated_at")

_KEY = ("finding_source", "finding_source_key", "component_ref", "owner_kind", "owner_ref", "container_ref")
EXPOSURE_FIELDS = ("status", "opened_at", *_KEY)


#: compliance_core's finding status for a detection the scanner stopped observing without a fix (Q52).
WITHDRAWN_STATUS = "withdrawn"


class IncompleteHistory(RuntimeError):
    """A subject's history is not complete, so a transition time read from it could be wrong; nothing is kept."""

    def __init__(self, subjects: Sequence[str]) -> None:
        self.subjects = sorted(subjects)
        super().__init__(f"history not complete for {len(self.subjects)} subject(s): {', '.join(self.subjects)}")


class HostGroupsMissing(RuntimeError):
    """The report configuration names a host group the grid does not hold; nothing is kept (Q287b)."""

    def __init__(self, keys: Sequence[tuple[str, str]]) -> None:
        self.keys = sorted(keys)
        named = ", ".join(f"{group_type}/{stable_id}" for group_type, stable_id in self.keys)
        super().__init__(f"the configuration names {len(self.keys)} host group(s) the grid does not hold: {named}")


def named_host_groups(keys: Iterable[tuple[str, str]], *, db_alias: str) -> dict[str, tuple[str, str]]:
    """`{host group id: (host_group_type, stable_id)}` for the `computing_core__host_group`s a configuration names.

    Found by natural key, the group type being a dimension and `stable_id` a column. A key the grid does not hold
    raises `HostGroupsMissing` naming every such key (`req-fedramp-20x-vdr-grouping-9`).
    """
    from tap_plugin.computing_core.key_dimensions import HOST_GROUP_TYPE_ENTRY
    from tap_plugin.computing_core.models.host_group import HostGroup

    from tap_grid import natural_key
    from tap_grid.gryphon import read_scope

    found: dict[str, tuple[str, str]] = {}
    missing: list[tuple[str, str]] = []
    for group_type, stable_id in sorted(set(keys)):
        rows = natural_key.search(
            read_scope.node_relation(read_scope.DEFAULT_SCOPE, HostGroup, db_alias=db_alias),
            {HOST_GROUP_TYPE_ENTRY: group_type, "stable_id": stable_id},
        ).values_list("entity_id", flat=True)
        ids = [str(pk) for pk in rows]
        if not ids:
            missing.append((group_type, stable_id))
        for pk in ids:
            found[pk] = (group_type, stable_id)
    if missing:
        raise HostGroupsMissing(missing)
    return found


def host_groups_of(
    exposure_ids: Iterable[str], named: dict[str, tuple[str, str]], as_of: datetime, *, db_alias: str
) -> dict[str, tuple[tuple[str, str], ...]]:
    """`{exposure id: the named groups its host is a member of at as_of}`, for exposures with no container and one host.

    The host is the exposure's `OWNED_BY_HOST` target or, for a program owner, the host that runs the program
    (`analysis.exposure_targets`, the same reading the analysis records use). An exposure with a container, with no
    host, or whose program runs on more than one host is absent: it is never consolidated. A membership edge made after
    `as_of` is left out, like every other edge the report reads (`req-fedramp-20x-vdr-mapping-15`).
    """
    from ..analysis import exposure_targets

    if not named:
        return {}
    groups_of_host: dict[str, set[tuple[str, str]]] = defaultdict(set)
    for host, group in _pairs(MEMBER_OF_HOST_GROUP, targets=named, db_alias=db_alias, as_of=as_of):
        groups_of_host[host].add(named[group])
    out: dict[str, tuple[tuple[str, str], ...]] = {}
    for exposure, levels in exposure_targets(exposure_ids, db_alias=db_alias, as_of=as_of).items():
        if levels["container"] or len(levels["host"]) != 1:
            continue
        (host,) = levels["host"]
        if groups_of_host.get(host):
            out[exposure] = tuple(sorted(groups_of_host[host]))
    return out


def grid_histories(
    subjects: Iterable[str],
    fields: Sequence[str],
    *,
    as_of: datetime | None = None,
    made_by: dict[str, str] | None = None,
) -> dict[str, list[tuple[datetime, dict[str, Any]]]]:
    """`{subject: [(recorded_at, values), ...]}`, oldest first, for the versions that changed one of `fields`.

    With `as_of`, a version recorded after it is left out, so the report reads every subject as it stood at its own
    `generated_at` (Issue# 84 - fedramp-20x-vdr-tap): a write committed after the clock read but before this read cannot
    move a record out of the report it belongs to.

    The one caller of core's history read (`req-fedramp-20x-vdr-report-action-6`): every subject is read in one
    `timelines` call, which is one statement per history table however many subjects there are. A subject whose
    history is not complete fails the read, naming every such subject: a partial history would under-report a
    reduction or drop a record that closed inside the period. A subject with no entity row, or of a type that keeps
    no history, raises what the single-subject read raises for it.

    `made_by`, when given, is filled with `{subject: the batch that made it}` from each subject's first recorded
    version; a subject made outside a batch is left out. It is how the batch that made an edge since retired is
    known, whose spine row now names the batch that retired it.
    """
    from tap_grid.history import timelines

    wanted = sorted(set(subjects))
    found = timelines(wanted, fields=list(fields))
    out: dict[str, list[tuple[datetime, dict[str, Any]]]] = {}
    incomplete: list[str] = []
    for subject in wanted:
        line = found.timeline(subject)
        if not line.complete:
            incomplete.append(subject)
            continue
        if made_by is not None and line.entries:
            first = min(line.entries, key=lambda e: e.version)
            if first.batch_id is not None:
                made_by[subject] = str(first.batch_id)
        out[subject] = [
            (e.recorded_at, dict(e.values))
            for e in line.entries
            if e.change != "-" and (as_of is None or e.recorded_at <= as_of)
        ]
    if incomplete:
        raise IncompleteHistory(incomplete)
    return out


class InstantAfterClock(ValueError):
    """The instant asked about is later than the clock: a report of the future is refused, never answered as now."""

    def __init__(self, as_of: datetime, clock: datetime) -> None:
        self.as_of, self.clock = as_of, clock
        super().__init__(
            f"the report instant {as_of.isoformat()} is later than the clock, {clock.isoformat()}: "
            "the grid cannot be read as of a time that has not come"
        )


def refuse_future_instant(as_of: datetime) -> None:
    """Raise `InstantAfterClock`, naming both values, when `as_of` is later than the application's clock.

    Core's as-of listings refuse such an instant themselves (`req-grid-history-as-of` rule 8). This refuses it first,
    before anything is read, and in the report's own words.
    """
    from django.utils import timezone

    clock = timezone.now()
    if as_of > clock:
        raise InstantAfterClock(as_of, clock)


def grid_edges(
    edge_types: Sequence[str],
    as_of: datetime,
    *,
    sources: Iterable[str] | None = None,
    targets: Iterable[str] | None = None,
) -> list[Any]:
    """The edges of `edge_types` that existed at `as_of`, as core's `EdgeAsOf` rows, in entity id order.

    Unlike a live read cut at `as_of`, this lists an edge retired since: a finding deleted, or moved to another
    exposure, after a report's instant is still in that report (`req-fedramp-20x-vdr-mapping-15`). Each row says when
    the edge was made (`recorded_at`; these edges are never rewritten) and whether its target existed then
    (`target_present`). `sources` and `targets` name the nodes the edges leave and arrive at; one of them is given.

    The plugin's one caller of core's as-of edge listing (`tap_grid.history.edges_as_of`): one call reads the edge
    history once, the spine once and each endpoint type's history once, however many edges there are. An edge whose
    history is not complete fails the read, as in `grid_histories`. An `as_of` later than the clock is refused
    (`InstantAfterClock`).
    """
    from tap_grid.history import edges_as_of

    refuse_future_instant(as_of)
    found = edges_as_of(
        list(edge_types),
        as_of=as_of,
        sources=None if sources is None else sorted(set(sources)),
        targets=None if targets is None else sorted(set(targets)),
    )
    if found.incomplete:
        raise IncompleteHistory(found.incomplete)
    return list(found.rows)


def unlinked_at_close(
    asked: Mapping[str, Iterable[datetime]], linked_since: Mapping[str, Iterable[datetime]]
) -> set[tuple[str, datetime]]:
    """The `(finding id, instant)` pairs of `asked` at which the finding concerned no vulnerability
    (`req-fedramp-20x-vdr-supersession-9`).

    `asked` is, for each finding that read `open` when an exposure of it closed, those closing instants.
    `linked_since` is, for each finding, when each `CONCERNS_COMPLIANCE_VULNERABILITY` edge the caller already holds
    was made: an edge made at or before an instant and still held was there at that instant, so the pair is linked and
    costs nothing. The others are answered from the edges as they stood at the closing itself, since a link removed
    after the close is not among the caller's: one as-of listing (`grid_edges`) for each distinct instant left, with
    every finding asked about at that instant in the one call.
    """
    left: dict[datetime, set[str]] = defaultdict(set)
    for finding, instants in asked.items():
        known = list(linked_since.get(finding, ()))
        for instant in instants:
            if not any(since <= instant for since in known):
                left[instant].add(finding)
    out: set[tuple[str, datetime]] = set()
    for instant, findings in sorted(left.items()):
        linked = {
            str(edge.from_entity_id)
            for edge in grid_edges([CONCERNS], instant, sources=findings)
            if edge.target_present is not False
        }
        out.update((finding, instant) for finding in findings if finding not in linked)
    return out


def _findings_at(ids: Iterable[str], as_of: datetime, *, db_alias: str) -> dict[str, Any]:
    """`{finding id: row}` for the findings that existed at `as_of`: the live ones as they are, and one deleted since
    as it stood at `as_of` (`FINDING_FIELDS` only), so a report of an instant before the deletion still holds it.

    One live read; one as-of read more (`tap_grid.history.nodes_as_of`) only when a finding named is not live.
    """
    from tap_plugin.compliance_core.models.compliance_finding import ComplianceFinding

    return _nodes_at(ComplianceFinding, FINDING_TYPE, FINDING_FIELDS, ids, as_of, db_alias=db_alias)


def _vulnerabilities_at(ids: Iterable[str], as_of: datetime, *, db_alias: str) -> dict[str, Any]:
    """`{vulnerability id: row}` for the vulnerabilities that existed at `as_of`, read as `_findings_at` reads
    findings: one deleted since is held as it stood at `as_of` (`VULNERABILITY_FIELDS` only), so a report of an
    instant before the deletion still cites it.
    """
    from tap_plugin.compliance_core.models.compliance_vulnerability import ComplianceVulnerability

    return _nodes_at(ComplianceVulnerability, VULNERABILITY_TYPE, VULNERABILITY_FIELDS, ids, as_of, db_alias=db_alias)


def _nodes_at(
    model: type, type_name: str, fields: Sequence[str], ids: Iterable[str], as_of: datetime, *, db_alias: str
) -> dict[str, Any]:
    """`{id: row}` for the nodes of one type that existed at `as_of`: the live ones as they are, and each one deleted
    since as a row of `fields` as it stood at `as_of`.

    One live read; one as-of read more (`tap_grid.history.nodes_as_of`) only when a node named is not live. A node
    whose history is not complete fails the read, naming it.
    """
    from tap_grid.history import nodes_as_of

    wanted = sorted(set(ids))
    found = _nodes(model, wanted, db_alias=db_alias)
    retired = [n for n in wanted if n not in found]
    if retired:
        refuse_future_instant(as_of)
        listed = nodes_as_of(type_name, as_of=as_of, ids=retired, fields=list(fields))
        if listed.incomplete:
            raise IncompleteHistory(listed.incomplete)
        for row in listed.rows:
            found[str(row.entity_id)] = SimpleNamespace(
                **{f: model._meta.get_field(f).to_python(row.values.get(f)) for f in fields}  # type: ignore[attr-defined]
            )
    return found


def timeframes(fedramp_class: str, *, db_alias: str) -> Timeframes:
    """The configured class's timeframe rows as plain values (`req-fedramp-20x-vdr-timeframe`)."""
    return Timeframes(
        fedramp_class=fedramp_class,
        evaluation_hours=evaluation_hours(fedramp_class, db_alias=db_alias),
        acceptance_hours=acceptance_hours(db_alias=db_alias),
        deadline_hours=lambda pain, column: deadline_hours(fedramp_class, pain, column, db_alias=db_alias),
    )


def _pairs(edge_type: str, *, sources: Iterable[str] | None = None, targets: Iterable[str] | None = None,
           db_alias: str, as_of: datetime, unchanged: bool = False) -> list[tuple[str, str]]:  # fmt: skip
    """The edges that existed at ``as_of``: one made after it is left out. With ``unchanged``, so is one written after
    it, which then reads as absent, the worst case (an edge that decides a factor, as `backed_pain` reads one)."""
    from tap_grid.gryphon import read_scope

    rel = read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias=db_alias).filter(edge_type=edge_type)
    if sources is not None:
        rel = rel.filter(from_entity_id__in=sorted(set(sources)))
    if targets is not None:
        rel = rel.filter(to_entity_id__in=sorted(set(targets)))
    found = [(str(e), str(a), str(b)) for e, a, b in rel.values_list("entity_id", "from_entity_id", "to_entity_id")]
    ids = [e for e, _a, _b in found]
    if unchanged:
        late = changed_after(ids, as_of, db_alias=db_alias)
    else:
        made = _created(ids, db_alias=db_alias)
        late = {e for e in ids if made.get(e, as_of) > as_of}
    return [(a, b) for e, a, b in found if e not in late]


def _nodes(model: type, ids: Iterable[str], *, db_alias: str) -> dict[str, Any]:
    from tap_grid.gryphon import read_scope

    wanted = sorted(set(ids))
    if not wanted:
        return {}
    rel = read_scope.node_relation(read_scope.DEFAULT_SCOPE, model, db_alias=db_alias).filter(entity_id__in=wanted)
    return {str(row.entity_id): row for row in rel}


def _created(ids: Iterable[str], *, db_alias: str) -> dict[str, datetime]:
    from tap_grid.models import Entity

    return {str(pk): at for pk, at in Entity.objects.using(db_alias).filter(pk__in=sorted(set(ids))).values_list("pk", "created_at")}


_UNSET = object()


def _at(model: type, versions: list[tuple[datetime, dict[str, Any]]], field: str, current: Any) -> Any:
    """`field`'s value in the last version given, typed as the model types it (history keeps JSON-ready values),
    else `current`: what the record said at the instant the versions were cut at, not what it says now."""
    value = _value_at(versions, field, _UNSET)
    if value is _UNSET:
        return current
    return model._meta.get_field(field).to_python(value)  # type: ignore[attr-defined]


def _value_at(versions: list[tuple[datetime, dict[str, Any]]], field: str, current: Any) -> Any:
    """`field`'s value in the last version given (the versions are already cut at `as_of`), else `current`."""
    value = current
    found = False
    for _at, vals in versions:
        if field in vals:
            value, found = vals[field], True
    return value if found else current


def _latest_into(versions: list[tuple[datetime, dict[str, Any]]], field: str, values: set[str]) -> datetime | None:
    """The time of the latest version in which `field` became one of `values` (from another value, or first)."""
    found: datetime | None = None
    before: Any = object()
    for at, vals in versions:
        if field in vals:
            now = vals[field]
            if now in values and before not in values:
                found = at
            before = now
    return found


def _left_open(versions: list[tuple[datetime, dict[str, Any]]]) -> tuple[datetime | None, Any]:
    """`(when, into)` of the latest version whose `status` left `open` (or began not open), else `(None, None)`."""
    found: tuple[datetime | None, Any] = (None, None)
    before: Any = "open"
    for at, vals in versions:
        if "status" in vals:
            now = vals["status"]
            if before == "open" and now != "open":
                found = (at, now)
            before = now
    return found


def covering_exceptions(finding_ids: Iterable[str], as_of: datetime, *, db_alias: str) -> dict[str, set[str]]:
    """`{finding id: {covering exception id}}` at `as_of`, from compliance_core's `finding-exception-coverage` runner.

    The runner returns at most its own `MAX_RESULTS` rows, sorted by finding id; when a call comes back full, every
    wanted finding after the last row returned is asked for by itself, so none is silently left uncovered. The
    runner reads open findings only: a resolved finding is reported `remediated`, which no exception changes except
    a false positive found before it closed.
    """
    from tap_plugin.compliance_core.searches.exception_coverage import MAX_RESULTS, finding_exception_coverage

    from tap_grid.models import Search

    wanted = {str(f) for f in finding_ids if f}
    if not wanted:
        return {}

    def rows(inputs: dict[str, Any]) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = finding_exception_coverage(
            Search(), {**inputs, "as_of": as_of.isoformat()}, db_alias=db_alias
        )["rows"]
        return found

    got = rows({"max_results": MAX_RESULTS})
    if len(got) >= MAX_RESULTS:
        last = str(got[-1]["entity_id"])
        for finding in sorted(f for f in wanted if f > last):
            got.extend(rows({"entity_id": finding}))
    covered = [row for row in got if row["covered"] and row.get("exception_id") and str(row["entity_id"]) in wanted]
    late = _coverage_changed_after(covered, as_of, db_alias=db_alias)
    out: dict[str, set[str]] = defaultdict(set)
    for row in covered:
        if (str(row["entity_id"]), str(row.get("instance_id") or "")) not in late:
            out[str(row["entity_id"])].add(str(row["exception_id"]))
    return out


def _coverage_changed_after(rows: list[dict[str, Any]], as_of: datetime, *, db_alias: str) -> set[tuple[str, str]]:
    """The `(finding, instance)` coverages that rest on a record or edge created or written after ``as_of``.

    The runner judges the times it reads as of ``as_of`` but reads the records live, so a later exception, instance,
    COVERS, GRANTS, EXEMPTS or scope edge, or a later CONCERNS edge from the finding, could cover a finding in an earlier
    report. Each such coverage reads as absent, the worst case (`req-fedramp-20x-vdr-mapping-15`).
    """
    from django.db.models import Q

    from tap_grid.gryphon import read_scope

    if not rows:
        return set()
    instances = {str(r.get("instance_id") or "") for r in rows} - {""}
    findings = {str(r["entity_id"]) for r in rows}
    edges = list(
        read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias=db_alias)
        .filter(
            Q(from_entity_id__in=sorted(instances))
            | Q(to_entity_id__in=sorted(instances))
            | Q(edge_type=CONCERNS, from_entity_id__in=sorted(findings))
        )
        .values_list("entity_id", "from_entity_id", "to_entity_id")
    )
    exceptions = {str(r["exception_id"]) for r in rows}
    late = changed_after([*instances, *exceptions, *(str(e) for e, _a, _b in edges)], as_of, db_alias=db_alias)
    touched = {str(n) for e, a, b in edges if str(e) in late for n in (a, b)}
    return {
        (str(r["entity_id"]), str(r.get("instance_id") or ""))
        for r in rows
        if {str(r["entity_id"]), str(r.get("instance_id") or ""), str(r["exception_id"])} & (late | touched)
    }


def _vex_as_of(vex_of: dict[str, tuple[Any, ...]], as_of: datetime, *, db_alias: str) -> dict[str, tuple[Any, ...]]:
    """Each exposure's VEX statements as they stood at ``as_of``: a statement made after it, or joined to its stream or
    vulnerability by an edge made after it, is left out, and a statement rewritten since is cited as it read then."""
    from tap_grid.gryphon import read_scope

    ids = {str(s["statement_id"]) for statements in vex_of.values() for s in statements}
    if not ids:
        return vex_of
    edges = [
        (str(e), str(s))
        for e, s in read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias=db_alias)
        .filter(edge_type__in=[SCOPED_TO, ASSESSES], from_entity_id__in=sorted(ids))
        .values_list("entity_id", "from_entity_id")
    ]
    made = _created([*ids, *(e for e, _s in edges)], db_alias=db_alias)
    late = {s for s in ids if made.get(s, as_of) > as_of} | {s for e, s in edges if made.get(e, as_of) > as_of}
    history = grid_histories(ids - late, STATEMENT_FIELDS, as_of=as_of)
    out: dict[str, tuple[Any, ...]] = {}
    for exposure, statements in vex_of.items():
        kept: list[dict[str, Any]] = []
        for statement in statements:
            sid = str(statement["statement_id"])
            versions = history.get(sid, [])
            if sid in late or _value_at(versions, "state", "current") != "current":
                continue
            row = dict(statement)
            for field in STATEMENT_FIELDS[1:]:
                row[field] = _value_at(versions, field, statement.get(field))
            kept.append(row)
        out[exposure] = tuple(sorted(kept, key=lambda s: (s["source"], s["source_key"], s["statement_id"])))
    return out


class _Holding(NamedTuple):
    """One `EXPOSES_COMPLIANCE_FINDING` edge as it stood at the report instant."""

    exposure: str
    finding: str
    since: datetime
    edge: str
    retired_since: bool


def exposure_facts(
    scheme: str, generated_at: datetime, *, db_alias: str, host_groups: dict[str, tuple[str, str]] | None = None
) -> list[ExposureFacts]:
    """Every exposure the grid holds, open and closed, with what its documents need, as of `generated_at`.

    `host_groups` is `named_host_groups`' answer for the groups the report configuration names; with it, each exposure
    also carries the named groups its host is in (`req-fedramp-20x-vdr-grouping`). Without it nothing more is read.

    An exposure is reported whether or not `scheme` evaluated it (`req-fedramp-20x-vdr-mapping`): with no
    evaluation, its PAIN is unknown and omitted. Its reachability and exploitability are the analysis resolutions,
    the same under every scheme, and are omitted when no record covers it. Which records fall in which period is the report core's call.
    """
    from tap_plugin.compliance_core.models.compliance_exception import ComplianceException
    from tap_plugin.compliance_core.models.compliance_finding import ComplianceFinding
    from tap_plugin.compliance_core.models.compliance_scanner import ComplianceScanner
    from tap_plugin.compliance_core.models.compliance_vulnerability import ComplianceVulnerability

    from tap_grid.gryphon import read_scope

    from ..models.vdr_evaluation import VdrEvaluation
    from ..models.vdr_exposure import VdrExposure

    refuse_future_instant(generated_at)
    exposures = {
        str(row.entity_id): row
        for row in read_scope.node_relation(read_scope.DEFAULT_SCOPE, VdrExposure, db_alias=db_alias)
    }
    if not exposures:
        return []
    # Vendor VEX statements (req-fedramp-20x-vdr-vex): the same join the reach makes, on the open exposures' reach rows.
    # A closed exposure is not in the reach (it is reported remediated, or left out as superseded), so it cites none.
    from ..exposures import open_exposure_rows

    vex_of = {row["exposure_id"]: tuple(row.get("vex") or ()) for row in open_exposure_rows(db_alias)}
    vex_of = _vex_as_of(vex_of, generated_at, db_alias=db_alias)
    # A source exposure stands for several findings (req-fedramp-20x-vdr-exposure-7); any other, one.
    # The edges are listed as of generated_at: one added later (a finding that joined the exposure) is not in this
    # report's instant, and one removed later (a finding deleted, or moved to another exposure) still is.
    findings_of: dict[str, set[str]] = defaultdict(set)
    holdings: list[_Holding] = []
    for edge in grid_edges([EXPOSES], generated_at, sources=exposures):
        if edge.target_present is False:
            continue  # its finding was already deleted at the instant
        findings_of[str(edge.from_entity_id)].add(str(edge.to_entity_id))
        holdings.append(
            _Holding(
                exposure=str(edge.from_entity_id),
                finding=str(edge.to_entity_id),
                since=edge.recorded_at,
                edge=str(edge.entity_id),
                retired_since=bool(edge.retired_since),
            )
        )
    findings = _findings_at({f for fs in findings_of.values() for f in fs}, generated_at, db_alias=db_alias)
    created = _created(findings, db_alias=db_alias)

    # Every edge below is cut at generated_at, and every field the report cites is read from history as of it: a
    # vulnerability enriched, a scanner renamed or a finding rewritten later belongs to a later report (mapping-15).
    # The vulnerability links are listed as of generated_at too, so a link removed later is still cited. When each was
    # made is kept: a link made by the time an exposure closed shows its finding was linked at that closing.
    vulns_of: dict[str, list[str]] = defaultdict(list)
    linked_since: dict[str, list[datetime]] = defaultdict(list)
    for edge in grid_edges([CONCERNS], generated_at, sources=findings):
        if edge.target_present is not False:
            vulns_of[str(edge.from_entity_id)].append(str(edge.to_entity_id))
            linked_since[str(edge.from_entity_id)].append(edge.recorded_at)
    vuln_rows = _vulnerabilities_at((v for vs in vulns_of.values() for v in vs), generated_at, db_alias=db_alias)
    vuln_history = grid_histories(vuln_rows, VULNERABILITY_FIELDS, as_of=generated_at)
    vulns = {
        v: SimpleNamespace(
            **{f: _at(ComplianceVulnerability, vuln_history.get(v, []), f, getattr(row, f)) for f in VULNERABILITY_FIELDS}
        )
        for v, row in vuln_rows.items()
    }

    scanner_of: dict[str, list[str]] = defaultdict(list)
    for scanner, finding in _pairs(DETECTS, targets=findings, db_alias=db_alias, as_of=generated_at):
        scanner_of[finding].append(scanner)
    scanner_rows = _nodes(ComplianceScanner, [s for ss in scanner_of.values() for s in ss], db_alias=db_alias)
    scanner_history = grid_histories(scanner_rows, ["name"], as_of=generated_at)
    scanner_name = {s: _at(ComplianceScanner, scanner_history.get(s, []), "name", row.name) for s, row in scanner_rows.items()}

    # Coverage is compliance_core's own computation (its finding-exception-coverage runner, its eight conditions), so
    # a finding the stackarmor rows call covered and the report calls covered always agree (atc2, hard-things Q-a).
    covering = covering_exceptions(findings, generated_at, db_alias=db_alias)
    in_force = _nodes(ComplianceException, {e for es in covering.values() for e in es}, db_alias=db_alias)

    # History: one call per subject kind (req-fedramp-20x-vdr-report-action-6).
    # Every history is cut at generated_at, and the statuses below are read from it: the report is of one instant.
    exposure_history = grid_histories(exposures, EXPOSURE_FIELDS, as_of=generated_at)
    finding_history = grid_histories(findings, FINDING_FIELDS, as_of=generated_at)
    exception_history = grid_histories(in_force, ["status", "expires_at"], as_of=generated_at)
    # An exposure reopened after generated_at still reads as opened when it was at the instant.
    opened_of = {
        xid: _at(VdrExposure, versions, "opened_at", exposures[xid].opened_at)
        for xid, versions in exposure_history.items()
        if versions
    }

    # The scheme's evaluation of each exposure as the method backs PAIN (evaluations.backed_pain): an evaluation or
    # EVALUATES_EXPOSURE edge created or written after generated_at, or an evaluation dated after it, is absent.
    evaluation_of: dict[str, str] = {}
    evaluations = {
        str(row.entity_id): row
        for row in read_scope.node_relation(read_scope.DEFAULT_SCOPE, VdrEvaluation, db_alias=db_alias).filter(
            scheme=scheme
        )
    }
    late_evaluations = changed_after(evaluations, generated_at, db_alias=db_alias)
    evaluations = {
        e: row
        for e, row in evaluations.items()
        if e not in late_evaluations and (row.evaluated_at is None or row.evaluated_at <= generated_at)
    }
    for evaluation, exposure in _pairs(
        EVALUATES, sources=evaluations, targets=exposures, db_alias=db_alias, as_of=generated_at, unchanged=True
    ):
        evaluation_of[exposure] = evaluation
    pain_of = backed_pain(sorted(exposures), scheme=scheme, db_alias=db_alias, as_of=generated_at, opened_at=opened_of)
    # As of generated_at, like every history: a record written later belongs to a later report (mapping-15).
    reach_of = resolve_reachability(sorted(exposures), db_alias=db_alias, as_of=generated_at, opened_at=opened_of)
    exploit_of = resolve_exploitability(sorted(exposures), db_alias=db_alias, as_of=generated_at, opened_at=opened_of)
    pain_history = grid_histories(evaluation_of.values(), ["pain"], as_of=generated_at)
    groups_of = host_groups_of(exposures, host_groups or {}, generated_at, db_alias=db_alias)

    # Q456: what each closed exposure's findings were at its latest closing: their status, and whether they concerned
    # a vulnerability. Both are of the closing, so a link removed after it never turns a remediated exposure into one
    # whose finding is gone.
    last_closed_of: dict[str, datetime] = {}
    status_at_close: dict[str, dict[str, Any]] = {}
    asked: dict[str, set[datetime]] = defaultdict(set)
    for xid, versions in exposure_history.items():
        if not versions or _value_at(versions, "status", exposures[xid].status) != "closed":
            continue
        entered = _latest_into(versions, "status", {"closed"})
        if entered is None:
            # It reads closed, so a complete history holds the version in which it became so: its first, if it
            # was made closed.
            raise IncompleteHistory([xid])
        last_closed_of[xid] = entered
        status_at_close[xid] = {
            f: _value_at([v for v in finding_history.get(f, []) if v[0] <= last_closed_of[xid]], "status", None)
            for f in findings_of.get(xid, ())
            if f in findings
        }
        for f, status in status_at_close[xid].items():
            if status == "open":
                asked[f].add(last_closed_of[xid])
    unlinked = unlinked_at_close(asked, linked_since)

    built: dict[str, ExposureFacts] = {}
    closed_now: set[str] = set()  # the exposures that read `closed` at generated_at
    completed_of: dict[str, datetime] = {}  # when each exposure's evaluation was complete, as far as it can be read now
    stood_in: set[str] = set()  # the exposures whose completion above is their `evaluated_at` standing in for it
    gone: dict[str, str] = {}  # the closed exposures whose finding is gone, and why (Q456)
    for xid, x in exposures.items():
        fids = sorted(f for f in findings_of.get(xid, ()) if f in findings)
        evaluation = evaluations.get(evaluation_of.get(xid, ""))
        pain, reach, exploit = pain_of.get(xid), reach_of[xid], exploit_of[xid]
        # Q201e: complete once the method backs PAIN and a record covers each flag; completed at the latest of the
        # three (req-fedramp-20x-vdr-mapping-17).
        completed_at = None
        if evaluation is not None and pain is not None and reach.value is not None and exploit.value is not None:
            completed_at = max(t for t in (evaluation.evaluated_at, reach.analyzed_at, exploit.analyzed_at) if t)
        if completed_at is not None:
            completed_of[xid] = completed_at
        elif evaluation is not None and pain is not None and evaluation.evaluated_at is not None:
            # For a replaced exposure, and a closed one that held a finding before another did (both read below). An
            # analysis record of a closed exposure may have been withdrawn since (the KEV and EPSS action withdraws its
            # own), so its completion cannot always be read again; the time its method backed PAIN stands for it. That
            # is never later than the completion was.
            completed_of[xid] = evaluation.evaluated_at
            stood_in.add(xid)
        if not exposure_history.get(xid):
            continue  # recorded only after generated_at: it did not exist at this report's instant
        exposure_closed = _value_at(exposure_history[xid], "status", x.status) == "closed"
        if exposure_closed:
            closed_now.add(xid)
        key = {f: str(_at(VdrExposure, exposure_history[xid], f, getattr(x, f)) or "") for f in _KEY}
        if not fids:
            # An exposure with no finding names nothing that can be reported. Closed, it is listed as left out: every
            # finding it had was deleted, taking its edge with it, so nothing was fixed (Q456). Open, the exposure
            # collector has not read the deletion yet, and it is skipped as before.
            if exposure_closed:
                left_at = last_closed_of[xid]
                gone[xid] = FINDING_DELETED
                built[xid] = ExposureFacts(
                    key=key,
                    open=False,
                    detected_at=None,
                    created_at=exposure_history[xid][0][0],
                    detection_source="",
                    finding_name="",
                    evaluated=evaluation is not None,
                    closed_at=left_at,
                    finding_gone_at=left_at,
                    finding_gone_reason=FINDING_DELETED,
                )
            continue
        fid = fids[0]
        finding_at = {
            f: {field: _at(ComplianceFinding, finding_history.get(f, []), field, getattr(findings[f], field))
                for field in FINDING_FIELDS}
            for f in fids
        }  # fmt: skip
        status_of = {f: finding_at[f]["status"] for f in fids}
        # Open while any of its findings is (a source exposure's binaries share one vulnerability on one runner).
        finding_open = any(status not in ("resolved", WITHDRAWN_STATUS) for status in status_of.values())
        is_open = not exposure_closed and finding_open
        withdrawn_at = None
        withdrawal_reason = None
        # The finding whose departure from open ended the exposure: the last to leave (one finding: that one).
        departures = {f: _left_open(finding_history.get(f, [])) for f in fids}
        last = max(fids, key=lambda f: (departures[f][0] is not None, departures[f][0] or generated_at, f))
        if not finding_open and status_of[last] == WITHDRAWN_STATUS:
            # Withdrawn only when the withdrawal ended the exposure: the finding's last departure from open went
            # straight to withdrawn (not resolved, then withdrawn), and no earlier than any closing of the exposure
            # (its package left, say) would have made it remediated.
            left_at, left_to = departures[last]
            closed = _latest_into(exposure_history[xid], "status", {"closed"}) if exposure_closed else None
            if left_to == WITHDRAWN_STATUS and (closed is None or left_at is None or left_at <= closed):
                withdrawn_at = left_at or generated_at
                withdrawal_reason = finding_at[last]["withdrawal_reason"]
        # Q456: a closed exposure with a finding that was still open when it closed and concerned no vulnerability then
        # closed because the finding lost its vulnerability, not because of a fix.
        gone_at = None
        gone_reason = None
        if exposure_closed:
            last_closed = last_closed_of[xid]
            gone_reason = finding_gone(
                {f: (status_at_close[xid].get(f), (f, last_closed) not in unlinked) for f in fids}
            )
            if gone_reason is not None:
                gone[xid] = gone_reason
                gone_at = last_closed
        closed_at = None
        if not is_open:
            times = [
                _latest_into(exposure_history.get(xid, []), "status", {"closed"}),
                *(_latest_into(finding_history.get(f, []), "status", {"resolved"}) for f in fids),
            ]
            closed_at = max((t for t in times if t is not None), default=None)
        # An exception counts for the exposure only when it covers every finding still open in it: one covering a
        # single binary's finding never settles the source's exposure (fail-safe).
        open_fids = [f for f in fids if status_of[f] not in ("resolved", WITHDRAWN_STATUS)] or fids
        covered = set.intersection(*(set(covering.get(f, ())) for f in open_fids))
        exc_facts = tuple(
            ExceptionFacts(
                kind=in_force[e].kind,
                justification=in_force[e].justification,
                description=in_force[e].description or "",
                in_force_since=_latest_into(exception_history.get(e, []), "status", {"active"})
                or in_force[e].granted_at
                or generated_at,
                key=(str(in_force[e].source or ""), str(in_force[e].source_key or "")),
            )
            for e in sorted(covered)
        )
        linked = [vulns[v] for v in sorted({v for f in fids for v in vulns_of.get(f, [])}) if v in vulns]
        names = [
            scanner_name[s]
            for s in sorted({s for f in fids for s in scanner_of.get(f, [])})
            if s in scanner_name and scanner_name[s]
        ]
        detected = [finding_at[f]["first_detected_at"] for f in fids if finding_at[f]["first_detected_at"] is not None]
        kev = any(bool(v.kev) for v in linked)
        epss = [v for v in linked if v.epss_score is not None]
        pain_versions = tuple(
            (at, vals.get("pain")) for at, vals in pain_history.get(evaluation_of.get(xid, ""), []) if "pain" in vals
        )
        built[xid] = (
            ExposureFacts(
                key=key,
                open=is_open,
                # The earliest detection of any of its findings: the vulnerability was on the runner from then.
                detected_at=min(detected, default=None),
                created_at=min((created[f] for f in fids if f in created), default=generated_at),
                detection_source=names[0] if names else finding_at[fid]["source"],
                finding_name=finding_at[fid]["name"] or "",
                vulnerabilities=tuple((v.vuln_id, v.title or "") for v in linked),
                evaluated=evaluation is not None,
                likely_exploitable=exploit.value,
                internet_reachable=reach.value,
                pain=pain,
                evaluated_at=completed_at,
                pain_versions=pain_versions,
                closed_at=closed_at,
                withdrawn_at=withdrawn_at,
                withdrawal_reason=withdrawal_reason,
                finding_gone_at=gone_at,
                finding_gone_reason=gone_reason,
                exceptions=exc_facts,
                cve_ids=tuple(sorted({i for v in linked for i in [v.vuln_id, *(v.aliases or [])] if str(i).startswith("CVE-")})),
                kev=kev,
                kev_added=min((v.kev_added for v in linked if v.kev and v.kev_added), default=None),
                kev_due_date=min((v.kev_due_date for v in linked if v.kev and v.kev_due_date), default=None),
                epss_score=max((v.epss_score for v in epss), default=None),
                epss_date=max((v.epss_date for v in epss if v.epss_date), default=None),
                vex=vex_of.get(xid, ()),
                # Q284a: an exposure with a container is never consolidated, whatever its host is in.
                host_groups=() if key["container_ref"] else groups_of.get(xid, ()),
            )
        )
    # Q457: when an exposure that held a finding before had its evaluation complete. An open one counts only by a
    # completion read in full: its evaluation is not complete otherwise, and it reads as unevaluated itself.
    vuln_ids_of = {f: {str(vulns[v].vuln_id) for v in vs if v in vulns} for f, vs in vulns_of.items()}

    def was_open(exposure: str, at: datetime) -> bool:
        versions = [v for v in exposure_history.get(exposure, []) if v[0] <= at]
        return _value_at(versions, "status", None) == "open"

    # Q467, Q469: nothing is taken from an exposure on another runner. Read once, and only when something asks.
    runners: dict[str, Runner | None] | None = None

    def on_one_runner(one: str, other: str) -> bool:
        nonlocal runners
        if runners is None:
            from ..analysis import exposure_targets

            targets = exposure_targets(exposures, db_alias=db_alias, as_of=generated_at)
            runners = {str(xid): runner_of(targets[str(xid)]) if str(xid) in targets else None for xid in exposures}
        return same_runner(runners.get(one), runners.get(other))

    earlier_of = _held_before(
        holdings, exposures, findings, vuln_ids_of, was_open, on_one_runner, db_alias=db_alias
    )
    carried_of = {
        xid: {y: completed_of[y] for y in others if y in completed_of and (y not in stood_in or y in closed_now)}
        for xid, others in earlier_of.items()
    }
    return _with_supersession(
        built, closed_now, completed_of, exposure_history, finding_history, generated_at,
        gone=gone, carried_of=carried_of, on_one_runner=on_one_runner, db_alias=db_alias,
    )  # fmt: skip


def _held_before(
    holdings: Sequence[_Holding],
    exposures: Mapping[str, Any],
    findings: Mapping[str, Any],
    vuln_ids_of: Mapping[str, set[str]],
    was_open: Callable[[str, datetime], bool],
    on_one_runner: Callable[[str, str], bool],
    *,
    db_alias: str,
) -> dict[str, frozenset[str]]:
    """`{exposure id: the exposures that held one of its findings before it, and carry their clock}` at the report
    instant (`supersession.held_before`, `req-fedramp-20x-vdr-supersession-10`). `was_open(exposure id, instant)` is
    the exposures' status history; which earlier holder counts is `supersession.holder_carries_clock`'s to say, and
    `on_one_runner` leaves out a holder on another runner (`supersession.same_runner`).

    An exposure that still has its edge to the finding at the instant is read from `holdings`. Edges one batch made
    were made together, whatever their own times say: two exposures opened for one finding in one collector run did
    not hold it one before the other. So each edge is given the earliest time among the edges its batch made.

    An exposure that lost its edge is not in `holdings`: the exposure collector removes a finding's edge from a held
    exposure when the finding moves to another open one (`edges_moved`), and only a source exposure can lose one
    finding and stay open. So, for each finding an exposure holds, the source exposures that could have held it are
    found by key: the finding's `source`, the `vuln_id` of a vulnerability it concerns, and the exposure's own owner
    and container. Each is then confirmed from the edges' history: the edges are listed as they stood when the
    receiving edge was made, which is before the collector removed the old one (it removes moved edges after every
    other write of its run).

    Reads: none when no finding has two holders and no exposure has such a candidate. Otherwise one spine read, and one
    as-of listing (`grid_edges`) for each batch that made a receiving edge with a candidate, not for each exposure:
    every such edge one batch made is asked about at the time the last of them was made.
    """
    from tap_grid.models import Entity

    from ..exposures import is_source_exposure

    held = {(h.exposure, h.finding) for h in holdings}
    holders: dict[str, int] = defaultdict(int)
    for h in holdings:
        holders[h.finding] += 1
    by_key: dict[tuple[str, ...], list[str]] = defaultdict(list)
    for yid, y in exposures.items():
        if is_source_exposure(y.component_ref):
            by_key[(y.finding_source, y.finding_source_key, y.owner_kind, y.owner_ref, y.container_ref)].append(yid)
    arrivals: list[tuple[_Holding, list[str]]] = []
    for h in holdings:
        x, finding = exposures.get(h.exposure), findings.get(h.finding)
        if x is None or finding is None or not by_key:
            continue
        candidates = sorted(
            {
                yid
                for vuln_id in vuln_ids_of.get(h.finding, ())
                for yid in by_key.get((finding.source, vuln_id, x.owner_kind, x.owner_ref, x.container_ref), ())
                if yid != h.exposure and (yid, h.finding) not in held
            }
        )
        if candidates:
            arrivals.append((h, candidates))
    # The batch that made each edge that matters: one of a finding with two holders, or one with a candidate. An edge
    # is never rewritten, so the batch that last changed a live one is the batch that made it. One retired since the
    # instant was last changed by its retirement, so the batch that made it is read from its history: a report of a
    # past instant must not read a same-run pair as one before the other because one edge was removed later. An edge
    # made outside a batch has none and stands alone.
    matters = {h.edge: h for h in holdings if holders[h.finding] > 1}
    matters.update({h.edge: h for h, _candidates in arrivals})
    asked = {edge for edge, h in matters.items() if not h.retired_since}
    batch_of: dict[str, str] = {}
    if asked:
        batch_of = {
            str(pk): f"batch:{batch}"
            for pk, batch in Entity.objects.using(db_alias)
            .filter(pk__in=sorted(asked))
            .values_list("pk", "last_changed_batch_id")
            if batch is not None
        }
    retired = sorted(edge for edge, h in matters.items() if h.retired_since)
    if retired:
        made_by: dict[str, str] = {}
        grid_histories(retired, [], made_by=made_by)
        batch_of.update({edge: f"batch:{batch}" for edge, batch in made_by.items()})
    made_with = {h.edge: batch_of.get(h.edge, f"edge:{h.edge}") for h in holdings}
    earliest: dict[str, datetime] = {}
    for h in holdings:
        group = made_with[h.edge]
        earliest[group] = min(earliest.get(group, h.since), h.since)
    current = [(h.exposure, h.finding, earliest[made_with[h.edge]]) for h in holdings]

    former: list[tuple[str, str, datetime]] = []
    groups: dict[str, list[tuple[_Holding, list[str]]]] = defaultdict(list)
    for h, candidates in arrivals:
        groups[made_with[h.edge]].append((h, candidates))
    for _group, members in sorted(groups.items()):
        listed = grid_edges(
            [EXPOSES],
            max(h.since for h, _candidates in members),
            sources={yid for _h, candidates in members for yid in candidates},
            targets={h.finding for h, _candidates in members},
        )
        former.extend((str(e.from_entity_id), str(e.to_entity_id), e.recorded_at) for e in listed)
    return held_before(current, former, was_open=was_open, on_one_runner=on_one_runner)


def _with_supersession(
    built: dict[str, ExposureFacts],
    closed_now: set[str],
    completed_of: dict[str, datetime],
    exposure_history: dict[str, list[tuple[datetime, dict[str, Any]]]],
    finding_history: dict[str, list[tuple[datetime, dict[str, Any]]]],
    generated_at: datetime,
    *,
    gone: Mapping[str, str],
    carried_of: Mapping[str, Mapping[str, datetime]],
    on_one_runner: Callable[[str, str], bool],
    db_alias: str,
) -> list[ExposureFacts]:
    """The facts with supersession applied (`req-fedramp-20x-vdr-supersession`), in the order built.

    An exposure is superseded at `generated_at` when it reads `closed` then and has a `SUPERSEDED_BY_EXPOSURE` edge to an
    exposure this report holds. The edges are cut at `generated_at` like every other read (`-mapping-15`): the collector
    writes an edge with the close it describes, so one made later describes a later close. A closed exposure with no edge (closed before the edge existed) is judged from the histories already read,
    cut at `generated_at`. Each exposure that is not superseded is given what it replaced: every superseded exposure
    before it in the chain, followed only through exposures on one runner (`on_one_runner`; George, Q469). An exposure
    superseded by one on another runner (a container that stopped while another ran the image) is still superseded,
    and the other takes nothing from it: no anchor, no reduction, no citation.

    An exposure whose finding is gone (`gone`) is not judged from history: history cannot see whether a finding still
    concerned a vulnerability, so the first of two exposures of one unlinked finding to close would read as replaced by
    the second. An edge the collector wrote for it stands.

    Each exposure that is not superseded also takes the earliest completed evaluation among the exposures that held
    one of its findings before it, or before an exposure it replaced (`carried_of`, Q457): a time, and nothing else.
    """
    from dataclasses import replace

    marks = dict(read_supersession(db_alias=db_alias, as_of=generated_at).successors)
    judged = judge_from_history(
        (x for x in closed_now if x in built and x not in marks and x not in gone),
        db_alias=db_alias, exposure_history=exposure_history, finding_history=finding_history,
    )  # fmt: skip
    marks.update({old: frozenset(new) for old, new in judged.items()})
    supersession = Supersession(marks)
    chain = scoped_to_runner(supersession, on_one_runner)
    superseded = {x for x in built if x in closed_now and any(s in built for s in supersession.of(x))}
    out: list[ExposureFacts] = []
    for xid, facts in built.items():
        if xid in superseded:
            out.append(
                replace(
                    facts,
                    superseded_at=_latest_into(exposure_history[xid], "status", {"closed"}) or generated_at,
                    superseded_by=tuple(sorted(tracking_id(built[s].key) for s in supersession.of(xid) if s in built)),
                )
            )
            continue
        before = sorted(p for p in chain.predecessors(xid) if p in superseded)
        carried = [at for holder in (xid, *before) for at in carried_of.get(holder, {}).values()]
        if carried:
            facts = replace(facts, held_before_evaluated_at=min(carried))
        if not before:
            out.append(facts)
            continue
        out.append(
            replace(
                facts,
                replaces=tuple(sorted(tracking_id(built[p].key) for p in before)),
                predecessor_evaluated_at=min((completed_of[p] for p in before if p in completed_of), default=None),
                predecessor_pain_versions=tuple(built[p].pain_versions for p in before if built[p].pain_versions),
            )
        )
    return out
