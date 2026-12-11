"""Vendor VEX statements on the reach rows (`req-fedramp-20x-vdr-vex`).

A vendor's VEX statement (compliance_core `compliance_vex_statement`) is a claim, not a decision. It scopes to a
computing_core `package_stream` (`ecosystem`, `distro`, `repository`, `name`), and computing_core leaves the join from a
host's installed package to its stream to the reader. This module is that join: for each package-carried reach row on a
known host, it derives the stream key from the grid and lists the current statements on that stream that assess the
row's vulnerability.

Mark and cite only (George, atc2 Q39a, 2026-12-11): the statements are cited on the row and in the report and change
nothing else. Withdrawn statements are never read. The join writes nothing and reads through `read_scope`.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any
from urllib.parse import parse_qs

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
#: The host's live operating systems do not all map to one token: two tokens, or a mapped one beside an unmapped one.
DISTRO_AMBIGUOUS = "distro_ambiguous"
#: The package draws DERIVES_FROM_SOURCE_PACKAGE to more than one source name, so its stream cannot be chosen.
SOURCE_AMBIGUOUS = "source_ambiguous"
UNJOINED_REASONS = (NOT_A_PACKAGE, NO_HOST, NO_OPERATING_SYSTEM, DISTRO_NOT_MAPPED, DISTRO_AMBIGUOUS, SOURCE_AMBIGUOUS)

StreamKey = tuple[str, str, str, str]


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
        tokens = {DISTRO_TOKENS[r] for r in live if r in DISTRO_TOKENS}
        if not tokens:
            out[host] = (DISTRO_NOT_MAPPED,)
        elif len(tokens) > 1 or any(r not in DISTRO_TOKENS for r in live):
            out[host] = (DISTRO_AMBIGUOUS,)  # fail closed: every live operating system must map to the one token
        else:
            out[host] = tokens.pop()
    return out


def _package_parts(packages: list[str], *, db_alias: str) -> dict[str, tuple[str, str, str] | tuple[str]]:
    """`{package: (ecosystem, repository, name)}`: the source package's name when one is drawn, else the package's.

    A package drawn to more than one source name maps to the reason, as a 1-tuple: it joins nothing.
    """
    from tap_plugin.computing_core.models import Package, SourcePackage

    scope = read_scope.DEFAULT_SCOPE
    own = {
        str(entity): (ecosystem, repository_of(purl), name)
        for entity, ecosystem, name, purl in read_scope.node_relation(scope, Package, db_alias=db_alias)
        .filter(entity_id__in=packages)
        .values_list("entity_id", "ecosystem", "name", "purl")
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
    out: dict[str, tuple[str, str, str] | tuple[str]] = {}
    for package, (ecosystem, repository, name) in own.items():
        names = sorted({source_names[s] for s in sources.get(package, ()) if s in source_names})
        if len(names) > 1:
            out[package] = (SOURCE_AMBIGUOUS,)  # fail closed: never pick one source's statements
        else:
            out[package] = (ecosystem, repository, names[0] if names else name)
    return out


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


def vex_for(rows: list[dict[str, Any]], *, db_alias: str) -> list[dict[str, Any]]:
    """Set `vex`, `vex_stream` and `vex_unjoined_reason` on every reach row, in place, and return the rows."""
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
    parts = _package_parts(packages, db_alias=db_alias) if packages else {}

    joined: dict[int, tuple[StreamKey, str]] = {}
    for i, row in enumerate(rows):
        row["vex"] = []
        row["vex_stream"] = None
        row["vex_unjoined_reason"] = None
        carrier = row.get("component_id")
        if carrier not in parts:
            row["vex_unjoined_reason"] = NOT_A_PACKAGE
            continue
        host = row.get("host_id")
        if not host:
            row["vex_unjoined_reason"] = NO_HOST
            continue
        distro = distros.get(host, (NO_OPERATING_SYSTEM,))
        if isinstance(distro, tuple):
            row["vex_unjoined_reason"] = distro[0]
            continue
        part = parts[carrier]
        if len(part) == 1:
            row["vex_unjoined_reason"] = part[0]
            continue
        ecosystem, repository, name = part
        key: StreamKey = (ecosystem, distro, repository, name)
        row["vex_stream"] = {"ecosystem": ecosystem, "distro": distro, "repository": repository, "name": name}
        joined[i] = (key, row["vuln_id"])
    found = statements_for(set(joined.values()), db_alias=db_alias)
    for i, pair in joined.items():
        rows[i]["vex"] = [dict(s) for s in found.get(pair, [])]
    return rows
