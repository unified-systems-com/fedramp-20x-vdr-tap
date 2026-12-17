"""Which asset a finding belongs to, as an importable function and a `module` Search runner (`req-fedramp-20x-vdr-reach`).

A method that scores a finding by what its asset needs has to know which asset the finding belongs to. This ships that
answer once so every method plugin reuses it. It names the owner of each open finding and the programs involved, reads no
profile and scores nothing, and stores nothing: it is computed on read.

The unit is one finding on one owner, on one host or in one container. **Where the finding was found decides the
host** (`req-fedramp-20x-vdr-reach-16`): a finding with a `FOUND_ON_COMPLIANCE_TARGET` edge (compliance_core) is on the
nodes that edge names and nowhere else, so a package node shared by many hosts never credits one host's finding to
another. A target that is a `computing_core__host` is the host; any other target yields one row with no owner that names
it (`found_on_id`). A finding with no found-on edge (Grype: keyed by vulnerability and package, with no host) keeps the
fan-out to every host that installs its package (ruled by George, Q11a, 2026-12-10).

On a host, ownership is decided per runner (`req-fedramp-20x-vdr-reach-17`): each container that runs the host as its
image (`RUNS_IMAGE`), or the host itself when no container does, so a VM host owns its findings with no container needed.
A container that runs an image index also runs each platform image the index lists (`INDEXES_PLATFORM_IMAGE`,
`req-fedramp-20x-vdr-reach-19`): a runtime reports the index it pulled, a scanner the platform image it analysed.
A program the runner runs (through `RUNS_PROGRAM`, followed program to program) owns the package when it is reachable
from the program's `RUNS_PACKAGE` root along `REQUIRES_PACKAGE`, or the library when it loads it; otherwise the runner
owns it, with its programs involved. Programs and containers refine the owner and are never required. The programs an
operating system holds are not the runner's programs here (they carry no profile by nature, so counting them would make
every runner High). A library finding with no found-on edge follows `LOADS_LIBRARY`. A finding the grid cannot tie to
anything yields one row with no owner, so the gap shows; nothing is dropped.

The row: `finding_id`, `vuln_id`, `component`, `component_id`, `owner_kind` (`program`, `container`, `host` or `none`),
`owner_id`, `owner`, `container_id`, `container`, `host_id`, `host` (the host the row is on: the found-on host, the
installing host, or the image host of the container), `found_on_id`, `found_on` (a found-on target that is not a host,
on a `none` row), `programs` (the `{id, name}` of every program involved), and `vex`, `vex_stream` and
`vex_unjoined_reason`, the vendor VEX statements on the row's package stream (`req-fedramp-20x-vdr-vex`, `searches/vex.py`);
`binary`, the package carrier's `{id, name, version}`; and `source_stream`, `source_route` and `source_unknown_reason`,
the row's source package stream when the grid states it, how, or why not (`req-fedramp-20x-vdr-exposure-8`, `-9`), which
the exposures key a source exposure on (`-exposure-7`). Open findings with a
`CONCERNS_COMPLIANCE_VULNERABILITY` edge only, the set the exposure collector covers. It reads the edges of the types it
follows in bulk (not narrowed to the selected findings) and walks each runner's programs once; the result limit is applied
after the rows are computed, so it bounds the answer and not the work. It has not been measured on a large grid.

Inputs: `entity_id` (optional, one finding) and `max_results` (1 to 5000). `reach_rows` returns every row unless
`max_results` is given, so a method plugin importing it never loses a finding silently. The Search runner defaults
`max_results` to 1000 and reports the exact number of rows it left out in its `warnings`.
"""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Iterable
from typing import Any

from tap_grid.gryphon import read_scope
from tap_grid.models import Search

CC = "compliance_core__"
COMP = "computing_core__"
FINDING_TYPE = CC + "compliance_finding"
CONCERNS_EDGE = "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core"
CARRIES_EDGE = "CARRIES_COMPLIANCE_FINDING__compliance_core"
INSTALLS_EDGE = "INSTALLS_PACKAGE__computing_core"
RUNS_IMAGE_EDGE = "RUNS_IMAGE__computing_core"
#: computing_core's index edge: an image index (a multi-platform manifest list) to a platform image it lists.
INDEXES_EDGE = "INDEXES_PLATFORM_IMAGE__computing_core"
RUNS_PROGRAM_EDGE = "RUNS_PROGRAM__computing_core"
RUNS_PACKAGE_EDGE = "RUNS_PACKAGE__computing_core"
REQUIRES_EDGE = "REQUIRES_PACKAGE__computing_core"
LOADS_EDGE = "LOADS_LIBRARY__computing_core"
#: compliance_core's found-on edge: a finding to the node it was found on, any type (Q7a, 2026-12-10).
FOUND_ON_EDGE = "FOUND_ON_COMPLIANCE_TARGET__compliance_core"
HOST_TYPE = COMP + "host"
PACKAGE_TYPE = COMP + "package"
LIBRARY_TYPE = COMP + "library"

#: Why a row has no owner (`req-fedramp-20x-vdr-reach-18`). An open vocabulary: these are the values reach writes,
#: documented, and a reader treats any other value as a reason it does not know (atc2 Q-r6a, 2026-12-11).
FOUND_ON_NOT_A_HOST = "found_on_not_a_host"  # found on a node that is not a computing_core host
NO_HOST_RECORD = "no_host_record"  # a package no host installs, or a library no program loads
#: A carrier that is neither a package nor a library (a scanner's own host record, say), with no found-on edge. Its
#: usual cause is a scanner host with no software inventory: the scanner could only carry the finding itself.
CARRIER_NOT_FOLLOWED = "carrier_not_followed"
NO_CARRIER = "no_carrier"  # neither a carrier nor a found-on edge
NO_OWNER_REASONS = (FOUND_ON_NOT_A_HOST, NO_HOST_RECORD, CARRIER_NOT_FOLLOWED, NO_CARRIER)
PROGRAM_TYPE = COMP + "program"

DEFAULT_MAX_RESULTS = 1000
MAX_RESULTS = 5000


def _inputs(inputs: dict[str, Any]) -> tuple[str | None, int | None]:
    entity_id = inputs.get("entity_id")
    if entity_id is not None and (not isinstance(entity_id, str) or not entity_id):
        raise ValueError("entity_id must be a non-empty string when given")
    max_results = inputs.get("max_results")
    if max_results is not None and (
        isinstance(max_results, bool) or not isinstance(max_results, int) or not 1 <= max_results <= MAX_RESULTS
    ):
        raise ValueError(f"max_results must be an integer from 1 to {MAX_RESULTS}")
    return entity_id, max_results


def _pairs(edge_type: str, *, db_alias: str, **filters: Any) -> list[tuple[str, str]]:
    rows = (
        read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias=db_alias)
        .filter(edge_type=edge_type, **filters)
        .values_list("from_entity_id", "to_entity_id")
    )
    return [(str(a), str(b)) for a, b in rows]


def _reach(starts: Iterable[str], step: dict[str, set[str]]) -> set[str]:
    """Everything reachable from the starts along the step map, the starts included."""
    seen: set[str] = set()
    queue = deque(starts)
    while queue:
        node = queue.popleft()
        if node in seen:
            continue
        seen.add(node)
        queue.extend(step.get(node, ()))
    return seen


def reach_rows(inputs: dict[str, Any] | None = None, *, db_alias: str = "default") -> list[dict[str, Any]]:
    """The reach rows for the open, vulnerability-linked findings, in a stable order. See the module docstring.

    Every row is returned unless `max_results` is given in `inputs`.
    """
    entity_id, max_results = _inputs(inputs or {})
    scope = read_scope.DEFAULT_SCOPE

    # The findings: open, concerning a vulnerability (the set req-fedramp-20x-vdr-collector-1 covers).
    finding_filters: dict[str, Any] = {
        "from_entity__entity_type": FINDING_TYPE,
        "from_entity__compliancefinding__status": "open",
    }
    if entity_id is not None:
        finding_filters["from_entity_id"] = entity_id
    vulns: dict[str, set[str]] = defaultdict(set)
    for finding, vuln in _pairs(CONCERNS_EDGE, db_alias=db_alias, **finding_filters):
        vulns[finding].add(vuln)
    if not vulns:
        return []
    findings = sorted(vulns)

    carriers: dict[str, set[str]] = defaultdict(set)
    for carrier, finding in _pairs(CARRIES_EDGE, db_alias=db_alias, to_entity_id__in=findings):
        carriers[finding].add(carrier)
    # Where each finding was found (req-fedramp-20x-vdr-reach-16): any node, so its type is read with the carriers'.
    found_on: dict[str, set[str]] = defaultdict(set)
    for finding, target in _pairs(FOUND_ON_EDGE, db_alias=db_alias, from_entity_id__in=findings):
        found_on[finding].add(target)
    carrier_ids = sorted({c for cs in carriers.values() for c in cs})
    target_ids = sorted({t for ts in found_on.values() for t in ts})
    types = {
        str(pk): etype
        for pk, etype in read_scope.node_relation(scope, None, db_alias=db_alias)
        .filter(pk__in=sorted(set(carrier_ids) | set(target_ids)))
        .values_list("pk", "entity_type")
    }
    packages = {c for c in carrier_ids if types.get(c) == PACKAGE_TYPE}
    libraries = {c for c in carrier_ids if types.get(c) == LIBRARY_TYPE}

    # Hosts of a package: host -INSTALLS_PACKAGE-> package. The containers of a host: container -RUNS_IMAGE-> host.
    hosts_of: dict[str, set[str]] = defaultdict(set)
    for host, package in _pairs(INSTALLS_EDGE, db_alias=db_alias, to_entity_id__in=sorted(packages)):
        hosts_of[package].add(host)
    all_hosts = {h for hs in hosts_of.values() for h in hs} | {t for t in target_ids if types.get(t) == HOST_TYPE}
    runners_of_image: dict[str, set[str]] = defaultdict(set)
    image_containers: set[str] = set()  # every node that runs an image: what a container is
    for container, host in _pairs(RUNS_IMAGE_EDGE, db_alias=db_alias):
        image_containers.add(container)
        runners_of_image[host].add(container)
    # A runtime reports the index it pulled and a scanner the platform image it analysed: two hosts. A container that
    # runs an index runs each platform image the index lists, at any depth of index (req-fedramp-20x-vdr-reach-19).
    indexes_of: dict[str, set[str]] = defaultdict(set)  # platform image (or a nested index) -> the indexes that list it
    for index, listed in _pairs(INDEXES_EDGE, db_alias=db_alias):
        indexes_of[listed].add(index)
    containers_of_host: dict[str, set[str]] = defaultdict(set)
    for host in all_hosts:
        for image in _reach((host,), indexes_of):  # the host itself, then every index that lists it
            containers_of_host[host] |= runners_of_image.get(image, set())

    # Programs: what a container or host runs, followed program to program; each program's closure over REQUIRES_PACKAGE.
    runs: dict[str, set[str]] = defaultdict(set)
    for source, program in _pairs(RUNS_PROGRAM_EDGE, db_alias=db_alias):
        runs[source].add(program)
    loads: dict[str, set[str]] = defaultdict(set)  # library -> programs that load it
    for program, library in _pairs(LOADS_EDGE, db_alias=db_alias, to_entity_id__in=sorted(libraries)):
        loads[library].add(program)
    roots: dict[str, set[str]] = defaultdict(set)
    for program, root in _pairs(RUNS_PACKAGE_EDGE, db_alias=db_alias):
        roots[program].add(root)
    requires: dict[str, set[str]] = defaultdict(set)
    for package, needed in _pairs(REQUIRES_EDGE, db_alias=db_alias):
        requires[package].add(needed)
    closure_cache: dict[str, set[str]] = {}

    def closure(program: str) -> set[str]:
        if program not in closure_cache:
            closure_cache[program] = _reach(roots.get(program, ()), requires)
        return closure_cache[program]

    runner_cache: dict[str, set[str]] = {}

    def programs_run_by(runner: str) -> set[str]:
        """Every program a container or host runs, directly or through another program; walked once per runner."""
        if runner not in runner_cache:
            runner_cache[runner] = _reach(runs.get(runner, ()), runs) - {runner}
        return runner_cache[runner]

    def programs_of(runner: str) -> list[str]:
        return sorted(programs_run_by(runner))

    def containers_running(program: str) -> list[str]:
        """Containers (nodes that run an image) that run the program, directly or through another program."""
        return sorted(c for c in image_containers if program in programs_run_by(c))

    # Names for every node a row can name.
    program_universe = {p for ps in runs.values() for p in ps} | {p for ps in loads.values() for p in ps}
    name_ids = sorted(program_universe | image_containers | all_hosts | set(carrier_ids) | set(target_ids))
    names = {
        str(pk): name or ""
        for pk, name in read_scope.node_relation(scope, None, db_alias=db_alias)
        .filter(pk__in=name_ids)
        .values_list("pk", "name")
    }

    def program_ref(program: str) -> dict[str, str]:
        return {"id": program, "name": names.get(program, "")}

    def on_runner(base: dict[str, Any], carrier: str | None, host: str, container: str | None) -> list[dict[str, Any]]:
        """The rows of one component on one runner: a container, or a host no container runs (req-fedramp-20x-vdr-reach-17).

        A program the runner runs owns the component when the component is in its package closure, or when the
        program loads the library; otherwise the runner owns it, with its programs involved.
        """
        runner = container or host
        programs = programs_of(runner)
        if carrier in packages:
            owners = [p for p in programs if carrier in closure(p)]
        elif carrier in libraries:
            owners = [p for p in programs if p in loads.get(carrier, ())]
        else:
            owners = []
        if owners:
            return [_row(base, "program", p, names, container, [program_ref(p)], host) for p in owners]
        kind = "container" if container else "host"
        return [_row(base, kind, runner, names, container, [program_ref(p) for p in programs], host)]

    def on_host(base: dict[str, Any], carrier: str | None, host: str) -> list[dict[str, Any]]:
        """Each container that runs the host as its image, or the host itself when none does."""
        containers = sorted(containers_of_host.get(host, ()))
        out: list[dict[str, Any]] = []
        for container in containers or [None]:
            out.extend(on_runner(base, carrier, host, container))
        return out

    rows: list[dict[str, Any]] = []
    for finding in findings:
        vuln_id = sorted(vulns[finding])[0]
        finding_carriers = sorted(carriers.get(finding, ()))
        targets = sorted(found_on.get(finding, ()))

        if targets:
            # Found on a node: that node is where the finding is, and nothing fans out (req-fedramp-20x-vdr-reach-16).
            for carrier in finding_carriers or [None]:
                for target in targets:
                    if types.get(target) == HOST_TYPE:
                        rows.extend(on_host(_base(finding, vuln_id, carrier, names), carrier, target))
                    else:
                        rows.append(_none_row(_base(finding, vuln_id, carrier, names), names, target, FOUND_ON_NOT_A_HOST))
            continue

        no_owner: list[str | None] = []  # components the grid could not tie to a host, container or program
        for carrier in finding_carriers:
            produced = False
            if carrier in packages:
                # No found-on edge (Grype): every host that installs the package (Q11a, req-fedramp-20x-vdr-reach-3).
                for host in sorted(hosts_of.get(carrier, ())):
                    rows.extend(on_host(_base(finding, vuln_id, carrier, names), carrier, host))
                    produced = True
            elif carrier in libraries:
                for program in sorted(loads.get(carrier, ())):
                    running = containers_running(program)
                    for container in running or [None]:
                        rows.append(_row(_base(finding, vuln_id, carrier, names), "program", program, names, container, [program_ref(program)], None))
                        produced = True
            if not produced:
                no_owner.append(carrier)
        if not finding_carriers:
            no_owner.append(None)
        for carrier in no_owner:
            if carrier is None:
                reason = NO_CARRIER
            elif carrier in packages or carrier in libraries:
                reason = NO_HOST_RECORD
            else:
                reason = CARRIER_NOT_FOLLOWED
            rows.append(_none_row(_base(finding, vuln_id, carrier, names), names, None, reason))
    rows = _dedupe(rows)
    rows.sort(
        key=lambda r: (
            r["finding_id"],
            r["host_id"] or "",
            r["container_id"] or "",
            r["owner_kind"],
            r["owner_id"] or "",
            r["found_on_id"] or "",
            r["component_id"] or "",
        )
    )
    rows = rows if max_results is None else rows[:max_results]
    # Vendor VEX statements on each row's package stream (req-fedramp-20x-vdr-vex): cited, never deciding.
    from .vex import vex_for

    return vex_for(rows, db_alias=db_alias)


def _base(finding: str, vuln_id: str, carrier: str | None, names: dict[str, str]) -> dict[str, Any]:
    return {
        "finding_id": finding,
        "vuln_id": vuln_id,
        "component": names.get(carrier, "") if carrier else "",
        "component_id": carrier,
    }


def _row(
    base: dict[str, Any],
    kind: str,
    owner_id: str,
    names: dict[str, str],
    container: str | None,
    programs: list[dict[str, str]],
    host: str | None,
) -> dict[str, Any]:
    return {
        **base,
        "owner_kind": kind,
        "owner_id": owner_id,
        "owner": names.get(owner_id, ""),
        "container_id": container,
        "container": names.get(container, "") if container else None,
        "host_id": host,
        "host": names.get(host, "") if host else None,
        "found_on_id": None,
        "found_on": None,
        "no_owner_reason": None,
        "programs": programs,
    }


def _none_row(base: dict[str, Any], names: dict[str, str], target: str | None, reason: str) -> dict[str, Any]:
    """A row with no owner, and why (`reason`, reach-18). ``target`` is the found-on node when it is not a host."""
    return {
        **base,
        "owner_kind": "none",
        "owner_id": None,
        "owner": None,
        "container_id": None,
        "container": None,
        "host_id": None,
        "host": None,
        "found_on_id": target,
        "found_on": names.get(target, "") if target else None,
        "no_owner_reason": reason,
        "programs": [],
    }


def _dedupe(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per finding, component, owner and container: a package carried twice or reached by two paths counts once.

    The component is keyed by its node id, never its name, so two packages of one name (another version or ecosystem) stay
    two rows.
    """
    seen: set[tuple[Any, ...]] = set()
    out: list[dict[str, Any]] = []
    for row in rows:
        key = (
            row["finding_id"],
            row["component_id"],
            row["owner_kind"],
            row["owner_id"],
            row["container_id"],
            row["host_id"],
            row["found_on_id"],
        )
        if key not in seen:
            seen.add(key)
            out.append(row)
    return out


def vdr_reach(search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """The `module` Search runner over `reach_rows`: one row per finding per owner, per host or container.

    req-fedramp-20x-vdr-reach-13
    """
    entity_id, max_results = _inputs(inputs)
    limit = DEFAULT_MAX_RESULTS if max_results is None else max_results
    everything = reach_rows({"entity_id": entity_id} if entity_id is not None else {}, db_alias=db_alias)
    rows = everything[:limit]
    warnings: dict[str, Any] = {}
    if len(everything) > len(rows):
        warnings["rows_omitted"] = [f"{len(everything) - len(rows)} of {len(everything)} rows were left out; max_results is {limit}"]
    return {
        "nodes": [],
        "edges": [],
        "rows": rows,
        "info": {"row_count": len(rows), "total_rows": len(everything)},
        "warnings": warnings,
    }
