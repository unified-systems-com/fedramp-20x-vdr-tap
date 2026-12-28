"""The report action's grid read: exposures and what they reach, reduced to `ExposureFacts` (req-fedramp-20x-vdr-mapping).

Everything is read through `tap_grid.gryphon.read_scope` with the caller's `db_alias`, on the run's own thread
(`req-tap-cares-collector-parallel` rule 14). Every history read goes through `grid_histories`, the plugin's only
caller of `tap_grid.history.timelines` (`req-fedramp-20x-vdr-report-action-6`): one many-subject read per call.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Sequence
from datetime import datetime
from types import SimpleNamespace
from typing import Any

from ..analysis import changed_after, resolve_exploitability, resolve_reachability
from ..deadlines import acceptance_hours, deadline_hours, evaluation_hours
from ..evaluations import backed_pain
from ..supersession import Supersession, judge_from_history, read_supersession
from .records import ExceptionFacts, ExposureFacts, Timeframes, tracking_id

EXPOSURE_TYPE = "fedramp_20x_vdr__vdr_exposure"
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
    subjects: Iterable[str], fields: Sequence[str], *, as_of: datetime | None = None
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
        out[subject] = [
            (e.recorded_at, dict(e.values))
            for e in line.entries
            if e.change != "-" and (as_of is None or e.recorded_at <= as_of)
        ]
    if incomplete:
        raise IncompleteHistory(incomplete)
    return out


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
    # An edge added after generated_at (a finding that joined the exposure later) is not in this report's instant.
    findings_of: dict[str, set[str]] = defaultdict(set)
    exposes = list(
        read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias=db_alias)
        .filter(edge_type=EXPOSES, from_entity_id__in=sorted(exposures))
        .values_list("entity_id", "from_entity_id", "to_entity_id")
    )
    made = _created([str(e) for e, _x, _f in exposes], db_alias=db_alias)
    for edge, exposure, finding in exposes:
        if made.get(str(edge), generated_at) <= generated_at:
            findings_of[str(exposure)].add(str(finding))
    findings = _nodes(ComplianceFinding, {f for fs in findings_of.values() for f in fs}, db_alias=db_alias)
    created = _created(findings, db_alias=db_alias)

    # Every edge below is cut at generated_at, and every field the report cites is read from history as of it: a
    # vulnerability enriched, a scanner renamed or a finding rewritten later belongs to a later report (mapping-15).
    vulns_of: dict[str, list[str]] = defaultdict(list)
    for finding, vuln in _pairs(CONCERNS, sources=findings, db_alias=db_alias, as_of=generated_at):
        vulns_of[finding].append(vuln)
    vuln_rows = _nodes(ComplianceVulnerability, [v for vs in vulns_of.values() for v in vs], db_alias=db_alias)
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

    built: dict[str, ExposureFacts] = {}
    closed_now: set[str] = set()  # the exposures that read `closed` at generated_at
    completed_of: dict[str, datetime] = {}  # when each exposure's evaluation was complete, as far as it can be read now
    for xid, x in exposures.items():
        fids = sorted(f for f in findings_of.get(xid, ()) if f in findings)
        if not fids:
            continue  # an exposure with no finding names nothing that can be reported
        fid = fids[0]
        finding_at = {
            f: {field: _at(ComplianceFinding, finding_history.get(f, []), field, getattr(findings[f], field))
                for field in FINDING_FIELDS}
            for f in fids
        }  # fmt: skip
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
            # For a replaced exposure only (read below). An analysis record of a closed exposure may have been
            # withdrawn since (the KEV and EPSS action withdraws its own), so its completion cannot always be read
            # again; the time its method backed PAIN stands for it. That is never later than the completion was.
            completed_of[xid] = evaluation.evaluated_at
        if not exposure_history.get(xid):
            continue  # recorded only after generated_at: it did not exist at this report's instant
        status_of = {f: finding_at[f]["status"] for f in fids}
        exposure_closed = _value_at(exposure_history[xid], "status", x.status) == "closed"
        if exposure_closed:
            closed_now.add(xid)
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
        key = {f: str(_at(VdrExposure, exposure_history[xid], f, getattr(x, f)) or "") for f in _KEY}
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
    return _with_supersession(
        built, closed_now, completed_of, exposure_history, finding_history, generated_at, db_alias=db_alias
    )


def _with_supersession(
    built: dict[str, ExposureFacts],
    closed_now: set[str],
    completed_of: dict[str, datetime],
    exposure_history: dict[str, list[tuple[datetime, dict[str, Any]]]],
    finding_history: dict[str, list[tuple[datetime, dict[str, Any]]]],
    generated_at: datetime,
    *,
    db_alias: str,
) -> list[ExposureFacts]:
    """The facts with supersession applied (`req-fedramp-20x-vdr-supersession`), in the order built.

    An exposure is superseded at `generated_at` when it reads `closed` then and has a `SUPERSEDED_BY_EXPOSURE` edge to an
    exposure this report holds. The edges are cut at `generated_at` like every other read (`-mapping-15`): the collector
    writes an edge with the close it describes, so one made later describes a later close. A closed exposure with no edge (closed before the edge existed) is judged from the histories already read,
    cut at `generated_at`. Each exposure that is not superseded is given what it replaced: every superseded exposure
    before it in the chain.
    """
    from dataclasses import replace

    marks = dict(read_supersession(db_alias=db_alias, as_of=generated_at).successors)
    judged = judge_from_history(
        (x for x in closed_now if x in built and x not in marks),
        db_alias=db_alias, exposure_history=exposure_history, finding_history=finding_history,
    )  # fmt: skip
    marks.update({old: frozenset(new) for old, new in judged.items()})
    supersession = Supersession(marks)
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
        before = sorted(p for p in supersession.predecessors(xid) if p in superseded)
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
