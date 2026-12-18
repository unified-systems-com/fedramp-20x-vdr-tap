"""Vendor VEX statements and the source package on the reach rows (`req-fedramp-20x-vdr-vex`, `-exposure-7`).

A vendor's VEX statement (compliance_core `compliance_vex_statement`) is a claim, not a decision. It scopes to a
computing_core `package_stream` (`ecosystem`, `distro`, `repository`, `name`), and computing_core leaves the join from a
host's installed package to its stream to the reader. This module is that join: for each package-carried reach row on a
known host, it derives the stream key from the grid and lists the current statements on that stream that assess the
row's vulnerability.

It also names the row's **source package stream** when the grid states it (George, Q197, 2026-12-17), so the exposure
collector counts one vulnerability once per source package on a runner instead of once per installed binary. The source
is known through one of two routes and never guessed: the package's `DERIVES_FROM_SOURCE_PACKAGE` edge to one source
name, or a current `fixed` statement for the row's vulnerability, on the host's distro token and the package's
ecosystem and repository, whose `binary_packages` names the package (compliance_core >= 0.9.9). Two sources, or an edge
and a statement that disagree, leave the source unknown, and the row says why (`source_unknown_reason`).

Mark and cite only (George, atc2 Q39a, 2026-12-11): the statements are cited on the row and in the report and change
nothing else; a `fixed` statement's `binary_packages` names a source and decides nothing about the finding. Withdrawn
statements are never read. The join writes nothing and reads through `read_scope`.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs

from tap_plugin.computing_core.operating_system_identity import OPERATING_SYSTEM_VERSION_UNKNOWN

from tap_grid.gryphon import read_scope

COMP = "computing_core__"
PACKAGE_TYPE = COMP + "package"
RUNS_OS_EDGE = "RUNS_OPERATING_SYSTEM__computing_core"
DERIVES_EDGE = "DERIVES_FROM_SOURCE_PACKAGE__computing_core"
SCOPED_TO_EDGE = "SCOPED_TO_COMPLIANCE_VEX_PRODUCT__compliance_core"
ASSESSES_EDGE = "ASSESSES_COMPLIANCE_VULNERABILITY__compliance_core"
CURRENT = "current"
#: The repository a package is taken to come from when its purl names none (atc2 Q39d option a). A documented guess: a
#: package from an opt-in repository whose purl does not say so matches the core stream's statements, not its own.
DEFAULT_REPOSITORY = "core"

#: `(os_id, version_id)` to the `distro` token statement writers use (atc2 Q39e option a). Documented and open: add a row
#: by a reviewed PR that names the writer's own spelling as its evidence. Nothing outside this table maps an operating
#: system to a token (`req-fedramp-20x-vdr-vex-8`).
DISTRO_TOKENS: dict[tuple[str, str], str] = {
    # Amazon Linux AMI 2018.03 (os-release ID=amzn, VERSION_ID=2018.03); vuln_mosaic and Amazon's CSAF spell it amzn1.
    ("amzn", "2018.03"): "amzn1",
    # Amazon Linux 2 (ID=amzn, VERSION_ID=2); spelled amzn2 by vuln_mosaic and Amazon's CSAF.
    ("amzn", "2"): "amzn2",
    # Amazon Linux 2023 (ID=amzn, VERSION_ID=2023); spelled amzn2023 by vuln_mosaic and Amazon's CSAF.
    ("amzn", "2023"): "amzn2023",
}

#: Why a row joined no stream (`req-fedramp-20x-vdr-vex-4`). An open vocabulary: these are the values written.
NOT_A_PACKAGE = "not_a_package"
NO_HOST = "no_host"
NO_OPERATING_SYSTEM = "no_operating_system"
DISTRO_NOT_MAPPED = "distro_not_mapped"
#: The host's live operating systems are all computing_core's version unknown: the writer knew the distribution and was
#: not told the release, so no stream can be chosen (George, Q245 c). Read before DISTRO_TOKENS.
DISTRO_VERSION_UNKNOWN = "distro_version_unknown"
#: The host's live operating systems do not all map to one token: two tokens, or a mapped one beside an unmapped one.
DISTRO_AMBIGUOUS = "distro_ambiguous"
#: The package draws DERIVES_FROM_SOURCE_PACKAGE to more than one source name, so its stream cannot be chosen.
SOURCE_AMBIGUOUS = "source_ambiguous"
UNJOINED_REASONS = (NOT_A_PACKAGE, NO_HOST, NO_OPERATING_SYSTEM, DISTRO_VERSION_UNKNOWN, DISTRO_NOT_MAPPED, DISTRO_AMBIGUOUS, SOURCE_AMBIGUOUS)

#: How a row's source package was known (`req-fedramp-20x-vdr-exposure-8`). An open vocabulary: these are the values written.
ROUTE_DERIVES = "derives_from_source"  # the package's one DERIVES_FROM_SOURCE_PACKAGE source name
ROUTE_FIXED_STATEMENT = "fixed_statement_binaries"  # a current fixed statement's binary_packages names the package
SOURCE_ROUTES = (ROUTE_DERIVES, ROUTE_FIXED_STATEMENT)

#: Why a row's source package is not known (`req-fedramp-20x-vdr-exposure-9`): any unjoined reason above (a source stream
#: needs a package, a host and one distro token, as the VEX join does), or one of these. An open vocabulary.
#: Two sources' current fixed statements for the row's vulnerability name the package.
BINARY_AMBIGUOUS = "binary_ambiguous"
#: The package's one source name by edge differs from the source whose fixed statement names it.
SOURCE_CONFLICT = "source_conflict"
#: No DERIVES_FROM_SOURCE_PACKAGE edge, and no current fixed statement for the row's vulnerability names the package.
NO_SOURCE = "no_source"
SOURCE_UNKNOWN_REASONS = (*UNJOINED_REASONS, BINARY_AMBIGUOUS, SOURCE_CONFLICT, NO_SOURCE)

FIXED = "fixed"
STREAM_FIELDS = ("ecosystem", "distro", "repository", "name")

StreamKey = tuple[str, str, str, str]


@dataclass(frozen=True)
class _Package:
    """What the join reads of one installed package: its own stream parts, its version, and its source names by edge."""

    ecosystem: str
    repository: str
    name: str
    version: str
    sources: tuple[str, ...]


def repository_of(purl: str | None) -> str:
    """The purl's `repository_id` qualifier, else the default (`req-fedramp-20x-vdr-vex-1`)."""
    if purl and "?" in purl:
        query = purl.split("?", 1)[1].split("#", 1)[0]
        found = parse_qs(query).get("repository_id")
        if found and found[0]:
            return found[0]
    return DEFAULT_REPOSITORY


def _pairs(edge_type: str, *, db_alias: str, **filters: Any) -> list[tuple[str, str]]:
    rows = (
        read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias=db_alias)
        .filter(edge_type=edge_type, **filters)
        .values_list("from_entity_id", "to_entity_id")
    )
    return [(str(a), str(b)) for a, b in rows]


def _distros(hosts: list[str], *, db_alias: str) -> dict[str, str | tuple[str, ...]]:
    """`{host: token}` for a host that maps to one token; else the reason, as a 1-tuple."""
    from tap_plugin.computing_core.models import OperatingSystem

    oses: dict[str, set[str]] = defaultdict(set)
    for host, os_id in _pairs(RUNS_OS_EDGE, db_alias=db_alias, from_entity_id__in=hosts):
        oses[host].add(os_id)
    os_ids = sorted({o for os_set in oses.values() for o in os_set})
    release = {
        str(entity): (os_id, version_id)
        for entity, os_id, version_id in read_scope.node_relation(
            read_scope.DEFAULT_SCOPE, OperatingSystem, db_alias=db_alias
        )
        .filter(entity_id__in=os_ids)
        .values_list("entity_id", "os_id", "version_id")
    }
    out: dict[str, str | tuple[str, ...]] = {}
    for host in hosts:
        live = [release[o] for o in oses.get(host, ()) if o in release]
        if not live:
            out[host] = (NO_OPERATING_SYSTEM,)
            continue
        if all(version_id == OPERATING_SYSTEM_VERSION_UNKNOWN for _, version_id in live):
            out[host] = (DISTRO_VERSION_UNKNOWN,)
            continue
        tokens = {DISTRO_TOKENS[r] for r in live if r in DISTRO_TOKENS}
        if not tokens:
            out[host] = (DISTRO_NOT_MAPPED,)
        elif len(tokens) > 1 or any(r not in DISTRO_TOKENS for r in live):
            out[host] = (DISTRO_AMBIGUOUS,)  # fail closed: every live operating system must map to the one token
        else:
            out[host] = tokens.pop()
    return out


def _packages(packages: list[str], *, db_alias: str) -> dict[str, _Package]:
    """`{package: _Package}`: its ecosystem, purl repository, name and version, and the source names it is drawn to."""
    from tap_plugin.computing_core.models import Package, SourcePackage

    scope = read_scope.DEFAULT_SCOPE
    own = {
        str(entity): (ecosystem, repository_of(purl), name, version or "")
        for entity, ecosystem, name, version, purl in read_scope.node_relation(scope, Package, db_alias=db_alias)
        .filter(entity_id__in=packages)
        .values_list("entity_id", "ecosystem", "name", "version", "purl")
    }
    sources: dict[str, set[str]] = defaultdict(set)
    for package, source in _pairs(DERIVES_EDGE, db_alias=db_alias, from_entity_id__in=packages):
        sources[package].add(source)
    source_ids = sorted({s for ss in sources.values() for s in ss})
    source_names = {
        str(entity): name
        for entity, name in read_scope.node_relation(scope, SourcePackage, db_alias=db_alias)
        .filter(entity_id__in=source_ids)
        .values_list("entity_id", "name")
    }
    return {
        package: _Package(
            ecosystem=ecosystem,
            repository=repository,
            name=name,
            version=version,
            sources=tuple(sorted({source_names[s] for s in sources.get(package, ()) if s in source_names})),
        )
        for package, (ecosystem, repository, name, version) in own.items()
    }


def naming_streams(vuln_ids: set[str], *, db_alias: str) -> dict[tuple[str, str, str, str, str], set[StreamKey]]:
    """`{(vulnerability id, ecosystem, distro, repository, binary name): {stream key, ...}}` from the current `fixed`
    statements that assess each vulnerability and whose `binary_packages` names the binary (`req-fedramp-20x-vdr-vex-10`).

    A statement names its binaries on the stream it is scoped to, which is its source package's stream: a binary is
    paired with its source in one `vendor_fix` entry at one version-release (`req-vuln-mosaic-csaf-vex-11`), so the
    binary shares the stream's ecosystem, distro and repository. A name listed by statements on two streams maps to both.
    """
    from tap_plugin.compliance_core.models.compliance_vex_statement import ComplianceVexStatement
    from tap_plugin.computing_core.models import PackageStream

    if not vuln_ids:
        return {}
    scope = read_scope.DEFAULT_SCOPE
    assesses: dict[str, set[str]] = defaultdict(set)  # statement -> the wanted vulnerabilities it assesses
    for statement, vuln in _pairs(ASSESSES_EDGE, db_alias=db_alias, to_entity_id__in=sorted(vuln_ids)):
        assesses[statement].add(vuln)
    if not assesses:
        return {}
    binaries: dict[str, list[str]] = {}
    for entity, names in (
        read_scope.node_relation(scope, ComplianceVexStatement, db_alias=db_alias)
        .filter(entity_id__in=sorted(assesses), state=CURRENT, status=FIXED)
        .values_list("entity_id", "binary_packages")
    ):
        if isinstance(names, list) and names:
            binaries[str(entity)] = [n for n in names if isinstance(n, str) and n]
    if not binaries:
        return {}
    scoped: dict[str, set[str]] = defaultdict(set)  # statement -> streams
    for statement, stream in _pairs(SCOPED_TO_EDGE, db_alias=db_alias, from_entity_id__in=sorted(binaries)):
        scoped[statement].add(stream)
    stream_keys = {
        str(entity): (ecosystem, distro, repository, name)
        for entity, ecosystem, distro, repository, name in read_scope.node_relation(scope, PackageStream, db_alias=db_alias)
        .filter(entity_id__in=sorted({s for ss in scoped.values() for s in ss}))
        .values_list("entity_id", *STREAM_FIELDS)
    }
    out: dict[tuple[str, str, str, str, str], set[StreamKey]] = defaultdict(set)
    for statement, names in binaries.items():
        for stream in scoped.get(statement, ()):
            key = stream_keys.get(stream)
            if key is None:
                continue
            ecosystem, distro, repository, _source = key
            for vuln in assesses[statement]:
                for name in names:
                    out[(vuln, ecosystem, distro, repository, name)].add(key)
    return dict(out)


def statements_for(
    keys: set[tuple[StreamKey, str]], *, db_alias: str
) -> dict[tuple[StreamKey, str], list[dict[str, Any]]]:
    """`{(stream key, vulnerability id): [statement, ...]}` for the current statements on each pair, sorted."""
    from tap_plugin.compliance_core.models.compliance_vex_statement import ComplianceVexStatement
    from tap_plugin.computing_core.models import PackageStream

    wanted = set(keys)
    if not wanted:
        return {}
    scope = read_scope.DEFAULT_SCOPE
    streams: dict[str, StreamKey] = {}
    by_key = {k for k, _ in wanted}
    for entity, ecosystem, distro, repository, name in (
        read_scope.node_relation(scope, PackageStream, db_alias=db_alias)
        .filter(name__in=sorted({k[3] for k in by_key}), distro__in=sorted({k[1] for k in by_key}))
        .values_list("entity_id", "ecosystem", "distro", "repository", "name")
    ):
        if (ecosystem, distro, repository, name) in by_key:
            streams[str(entity)] = (ecosystem, distro, repository, name)
    if not streams:
        return {}
    scoped: dict[str, list[tuple[str, str]]] = defaultdict(list)  # statement -> [(stream, locator)]
    for statement, stream, props in (
        read_scope.edge_relation(scope, db_alias=db_alias)
        .filter(edge_type=SCOPED_TO_EDGE, to_entity_id__in=sorted(streams))
        .values_list("from_entity_id", "to_entity_id", "properties")
    ):
        scoped[str(statement)].append((str(stream), (props or {}).get("locator") or ""))
    assesses: dict[str, set[str]] = defaultdict(set)
    for statement, vuln in _pairs(ASSESSES_EDGE, db_alias=db_alias, from_entity_id__in=sorted(scoped)):
        assesses[statement].add(vuln)
    current = (
        read_scope.node_relation(scope, ComplianceVexStatement, db_alias=db_alias)
        .filter(entity_id__in=sorted(scoped), state=CURRENT)
        .values_list(
            "entity_id", "source", "source_key", "author", "status", "justification", "action_statement", "stated_at"
        )
    )
    out: dict[tuple[StreamKey, str], list[dict[str, Any]]] = defaultdict(list)
    for entity, source, source_key, author, status, justification, action, stated_at in current:
        statement = str(entity)
        for stream, locator in scoped[statement]:
            for vuln in assesses.get(statement, ()):
                pair = (streams[stream], vuln)
                if pair in wanted:
                    out[pair].append(
                        {
                            "statement_id": statement,
                            "source": source,
                            "source_key": source_key,
                            "author": author,
                            "status": status,
                            "justification": justification,
                            "action_statement": action,
                            "stated_at": stated_at.isoformat() if stated_at else None,
                            "locator": locator,
                        }
                    )
    for found in out.values():
        found.sort(key=lambda s: (s["source"], s["source_key"], s["statement_id"]))
    return dict(out)


def _stream(key: StreamKey) -> dict[str, str]:
    return dict(zip(STREAM_FIELDS, key, strict=True))


def vex_for(rows: list[dict[str, Any]], *, db_alias: str) -> list[dict[str, Any]]:
    """Set the VEX and source fields on every reach row, in place, and return the rows.

    `vex`, `vex_stream` and `vex_unjoined_reason` (`req-fedramp-20x-vdr-vex`); `binary`, the `{id, name, version}` of a
    package carrier, else null; and `source_stream`, `source_route` and `source_unknown_reason`
    (`req-fedramp-20x-vdr-exposure-8`, `-9`): the row's source package stream when the grid states it, how, or why not.
    """
    carriers = sorted({r["component_id"] for r in rows if r.get("component_id")})
    types = {
        str(pk): etype
        for pk, etype in read_scope.node_relation(read_scope.DEFAULT_SCOPE, None, db_alias=db_alias)
        .filter(pk__in=carriers)
        .values_list("pk", "entity_type")
    }
    packages = sorted(c for c in carriers if types.get(c) == PACKAGE_TYPE)
    package_set = set(packages)
    hosts = sorted({r["host_id"] for r in rows if r.get("host_id") and r.get("component_id") in package_set})
    distros = _distros(hosts, db_alias=db_alias) if hosts else {}
    parts = _packages(packages, db_alias=db_alias) if packages else {}
    vulns = {str(r["vuln_id"]) for r in rows if r.get("vuln_id") and r.get("component_id") in package_set and r.get("host_id")}
    named = naming_streams(vulns, db_alias=db_alias) if vulns else {}

    joined: dict[int, tuple[StreamKey, str]] = {}
    for i, row in enumerate(rows):
        row["vex"] = []
        row["vex_stream"] = None
        row["vex_unjoined_reason"] = None
        row["binary"] = None
        row["source_stream"] = None
        row["source_route"] = None
        row["source_unknown_reason"] = None
        carrier = row.get("component_id")
        package = parts.get(carrier) if carrier else None
        if package is None:
            row["vex_unjoined_reason"] = row["source_unknown_reason"] = NOT_A_PACKAGE
            continue
        row["binary"] = {"id": carrier, "name": package.name, "version": package.version}
        host = row.get("host_id")
        if not host:
            row["vex_unjoined_reason"] = row["source_unknown_reason"] = NO_HOST
            continue
        distro = distros.get(host, (NO_OPERATING_SYSTEM,))
        if isinstance(distro, tuple):
            row["vex_unjoined_reason"] = row["source_unknown_reason"] = distro[0]
            continue
        if len(package.sources) > 1:
            # fail closed: never pick one source's statements, and never collapse on a guess
            row["vex_unjoined_reason"] = row["source_unknown_reason"] = SOURCE_AMBIGUOUS
            continue
        by_statement = named.get((str(row.get("vuln_id")), package.ecosystem, distro, package.repository, package.name), set())
        if package.sources:
            by_edge: StreamKey = (package.ecosystem, distro, package.repository, package.sources[0])
            key = by_edge  # the VEX join reads the edge's source, as before
            if by_statement and by_statement != {by_edge}:
                row["source_unknown_reason"] = SOURCE_CONFLICT
            else:
                row["source_stream"], row["source_route"] = _stream(by_edge), ROUTE_DERIVES
        elif len(by_statement) == 1:
            (key,) = by_statement
            row["source_stream"], row["source_route"] = _stream(key), ROUTE_FIXED_STATEMENT
        else:
            key = (package.ecosystem, distro, package.repository, package.name)
            row["source_unknown_reason"] = BINARY_AMBIGUOUS if by_statement else NO_SOURCE
        row["vex_stream"] = _stream(key)
        joined[i] = (key, row["vuln_id"])
    found = statements_for(set(joined.values()), db_alias=db_alias)
    for i, pair in joined.items():
        rows[i]["vex"] = [dict(s) for s in found.get(pair, [])]
    return rows
