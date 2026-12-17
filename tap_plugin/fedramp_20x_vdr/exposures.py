"""Exposures: node references, the key of a reach row, and the open exposures a method evaluates (`req-fedramp-20x-vdr-exposure`).

An exposure is one reach row (`req-fedramp-20x-vdr-reach`) kept as a node: a finding on a component in a container under an
owner. It names the component, owner and container by **node reference**, the referenced node's entity type and natural
key written canonically (`node_ref`), so the same nodes give the same key on every grid and nothing is keyed by an id.

A row whose source package the grid states (its `source_stream`, `searches/vex.py`) is counted once per source package
instead (George, Q197, 2026-12-17; `req-fedramp-20x-vdr-exposure-7`): its key names the finding source, the
vulnerability's `vuln_id` in place of one finding's `source_key`, and the source's `package_stream` reference as the
component, so the rows of every binary of that source, of every finding of that source and vulnerability, on one runner
under one owner, are one **source exposure**. It names its findings (`finding_ids`) and its binaries (`binaries`, with
`AFFECTS_COMPONENT` edges to each). Every other row keeps one exposure per binary, and its `source_unknown_reason` says why.

A node of a type that declares no natural key (or whose key has a hole) cannot be referenced. Its row degrades and is
kept (`-exposure-4`): an unreferenceable component sets `component_ref` to ``""``; an unreferenceable owner or container
makes the exposure `owner_kind` `none` with `owner_ref` ``""``, and the unreferenceable container's `container_ref` ``""``.
Two rows of one finding that degrade to the same key are one exposure. `exposure_rows` reports each degradation, by type,
so the collector can warn.

For method plugins:

- `open_exposure_rows(db_alias)` returns every open exposure with its key and the reach row it stands for, so a method can
  compute per exposure and write its evaluation keyed correctly (`evaluation_key`).
- `node_ref(entity_type, natural_key)` is the canonical reference, for a method that needs to build or compare one.
- `is_source_exposure(component_ref)` tells a source exposure's key from a binary's.

Reads go through `tap_grid.gryphon.read_scope` with the caller's `db_alias`; nothing here writes.
"""

from __future__ import annotations

import datetime
import decimal
import json
import uuid
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from tap_grid.gryphon import read_scope
from tap_grid.natural_key import constituting_properties, is_dimension, split_path

from .models.vdr_exposure import VdrExposure

EXPOSURE_TYPE = "fedramp_20x_vdr__vdr_exposure"
FINDING_TYPE = "compliance_core__compliance_finding"
EXPOSES_EDGE = "EXPOSES_COMPLIANCE_FINDING__fedramp_20x_vdr"
AFFECTS_EDGE = "AFFECTS_COMPONENT__fedramp_20x_vdr"
RUNS_IN_EDGE = "RUNS_IN_CONTAINER__fedramp_20x_vdr"
OWNED_BY_EDGE = "OWNED_BY_PROGRAM__fedramp_20x_vdr"
OWNED_BY_HOST_EDGE = "OWNED_BY_HOST__fedramp_20x_vdr"
#: computing_core's stream: the component a source exposure is keyed on (`req-fedramp-20x-vdr-exposure-7`).
STREAM_TYPE = "computing_core__package_stream"

#: The exposure's natural key, in declared order; an evaluation copies it and adds `scheme`.
EXPOSURE_KEY_FIELDS: tuple[str, ...] = VdrExposure.NATURAL_KEY

Key = tuple[str, str, str, str, str, str]


def _json_value(value: Any) -> Any:
    """A natural-key value as JSON: strings, numbers, booleans and JSON documents as they are; a UUID, date or decimal
    as its canonical text, so the reference is stable whatever Python type the column returns."""
    if value is None or isinstance(value, str | bool | int | float):
        return value
    if isinstance(value, uuid.UUID):
        return str(value).lower()
    if isinstance(value, datetime.datetime):
        aware = value if value.tzinfo is not None else value.replace(tzinfo=datetime.UTC)
        return aware.astimezone(datetime.UTC).isoformat()
    if isinstance(value, datetime.date):
        return value.isoformat()
    if isinstance(value, decimal.Decimal):
        return format(value.normalize(), "f")
    if isinstance(value, Mapping):
        return {str(k): _json_value(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_json_value(v) for v in value]
    return str(value)


def node_ref(entity_type: str, natural_key: Mapping[str, Any]) -> str:
    """The canonical reference of a node: ``{"type": <entity_type>, "key": {<entry>: <value>, ...}}`` as compact,
    sorted JSON (`req-fedramp-20x-vdr-exposure-2`).

    ``natural_key`` maps each entry of the type's ``NATURAL_KEY`` (a column, a JSON path, or a ``dimension:<name>``
    entry) to its value, the same map a GRIFT ``to_key`` carries.
    """
    if not isinstance(entity_type, str) or not entity_type:
        raise ValueError("entity_type must be a non-empty string")
    return json.dumps(
        {"type": entity_type, "key": {str(k): _json_value(v) for k, v in natural_key.items()}},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def is_source_exposure(component_ref: str | None) -> bool:
    """Whether an exposure key's `component_ref` is a `package_stream` reference: a source exposure (`-exposure-7`)."""
    if not component_ref:
        return False
    try:
        parsed = json.loads(component_ref)
    except ValueError:
        return False
    return isinstance(parsed, dict) and parsed.get("type") == STREAM_TYPE


def stream_ref(stream: Mapping[str, Any]) -> str:
    """The reference of a source stream `{ecosystem, distro, repository, name}`, as `references` would give the node:
    computed from the key, so the stream node need not be on the grid."""
    from tap_plugin.computing_core.models import PackageStream

    return node_ref(STREAM_TYPE, {f: stream[f] for f in PackageStream.NATURAL_KEY})


@dataclass(frozen=True)
class Reference:
    """What `references` found for one node: its type, and its reference or ``None`` when it cannot be referenced."""

    entity_type: str
    ref: str | None


def references(entity_ids: Iterable[str], *, db_alias: str = "default") -> dict[str, Reference]:
    """The reference of each live node named, from its model's ``NATURAL_KEY``.

    A node of a type with no tuple ``NATURAL_KEY`` (undeclared or keyless), of an unregistered type, or whose declared
    values have a hole, gets ``ref=None``. A node that is not live is absent from the answer.
    """
    from tap_grid.registry import get_model_class

    scope = read_scope.DEFAULT_SCOPE
    wanted = sorted({str(i) for i in entity_ids if i})
    if not wanted:
        return {}
    spine = {
        str(pk): (etype, dims or {})
        for pk, etype, dims in read_scope.node_relation(scope, None, db_alias=db_alias)
        .filter(pk__in=wanted)
        .values_list("pk", "entity_type", "dimensions")
    }
    by_type: dict[str, list[str]] = defaultdict(list)
    for pk, (etype, _) in spine.items():
        by_type[etype].append(pk)
    out: dict[str, Reference] = {}
    for etype, ids in sorted(by_type.items()):
        try:
            model = get_model_class(etype)
        except Exception:  # an unregistered type cannot be read through a model, so it cannot be referenced
            model = None
        declared = getattr(model, "NATURAL_KEY", None) if model is not None else None
        if not isinstance(declared, tuple) or not declared:
            out.update({pk: Reference(etype, None) for pk in ids})
            continue
        columns = sorted({split_path(entry)[0] for entry in declared if not is_dimension(entry)})
        values = {
            str(row["entity_id"]): row
            for row in read_scope.node_relation(scope, model, db_alias=db_alias)
            .filter(entity_id__in=ids)
            .values("entity_id", *columns)
        }
        for pk in ids:
            row = values.get(pk)
            if row is None:
                out[pk] = Reference(etype, None)
                continue
            key = constituting_properties(declared, row, spine[pk][1])
            if any(value is None for value in key.values()):
                out[pk] = Reference(etype, None)
            else:
                out[pk] = Reference(etype, node_ref(etype, key))
    return out


@dataclass
class ExposureRow:
    """One exposure the reach implies: its key, its display name, the ids its edges point at, and the reach rows it
    stands for (more than one when degraded rows of one finding share a key, or for a source exposure).

    ``finding_id`` is the smallest of ``finding_ids``; ``component_ids`` are the binaries of a source exposure, else the
    one component (or none). ``source`` is True for a source exposure (`-exposure-7`)."""

    key: Key
    name: str
    finding_id: str
    component_id: str | None
    container_id: str | None
    owner_id: str | None
    reach: list[dict[str, Any]] = field(default_factory=list)
    finding_ids: list[str] = field(default_factory=list)
    component_ids: list[str] = field(default_factory=list)
    source: bool = False

    @property
    def fields(self) -> dict[str, str]:
        return dict(zip(EXPOSURE_KEY_FIELDS, self.key, strict=True))


@dataclass
class ExposureSet:
    """The exposures a list of reach rows implies, with what degraded and what merged, and the findings with no key."""

    exposures: dict[Key, ExposureRow]
    degraded: Counter[str]  # entity type -> rows that lost a reference to a node of that type
    merged: Counter[str]  # entity type -> reach rows folded into another of the same key because of it
    unkeyed_findings: set[str]


def _finding_keys(finding_ids: Iterable[str], *, db_alias: str) -> dict[str, tuple[str, str]]:
    from tap_plugin.compliance_core.models.compliance_finding import ComplianceFinding

    return {
        str(entity_id): (source or "", source_key or "")
        for entity_id, source, source_key in read_scope.node_relation(
            read_scope.DEFAULT_SCOPE, ComplianceFinding, db_alias=db_alias
        )
        .filter(entity_id__in=sorted({str(f) for f in finding_ids}))
        .values_list("entity_id", "source", "source_key")
    }


def _vuln_ids(vulns: Iterable[str], *, db_alias: str) -> dict[str, str]:
    """`{vulnerability entity id: vuln_id}`, the vulnerability's natural key (compliance_core keys it by `vuln_id`)."""
    from tap_plugin.compliance_core.models.compliance_vulnerability import ComplianceVulnerability

    wanted = sorted({str(v) for v in vulns if v})
    if not wanted:
        return {}
    return {
        str(entity_id): vuln_id
        for entity_id, vuln_id in read_scope.node_relation(read_scope.DEFAULT_SCOPE, ComplianceVulnerability, db_alias=db_alias)
        .filter(entity_id__in=wanted)
        .values_list("entity_id", "vuln_id")
        if vuln_id
    }


def _ref_of(refs: dict[str, Reference], node_id: str | None, lost: list[str]) -> str | None:
    """The node's reference; ``""`` for no node; ``None`` for an unreferenceable one, whose type is appended to ``lost``."""
    if not node_id:
        return ""
    found = refs.get(str(node_id))
    if found is None or found.ref is None:
        lost.append(found.entity_type if found is not None else "unknown")
        return None
    return found.ref


def exposure_rows(rows: list[dict[str, Any]], *, db_alias: str = "default") -> ExposureSet:
    """The exposures `reach_rows` output implies, keyed by reference, degrading what cannot be referenced (`-exposure-4`).

    A finding with no ``source`` or ``source_key`` cannot be named by any exposure; it is returned in ``unkeyed_findings``
    and gets none.
    """
    findings = _finding_keys((r["finding_id"] for r in rows), db_alias=db_alias)
    vuln_ids = _vuln_ids((r.get("vuln_id") for r in rows if r.get("source_stream")), db_alias=db_alias)
    refs = references(
        [i for r in rows for i in (r.get("component_id"), r.get("owner_id"), r.get("container_id")) if i],
        db_alias=db_alias,
    )
    exposures: dict[Key, ExposureRow] = {}
    degraded: Counter[str] = Counter()
    merged: Counter[str] = Counter()
    unkeyed: set[str] = set()
    for row in rows:
        finding_id = str(row["finding_id"])
        source, source_key = findings.get(finding_id, ("", ""))
        if not source or not source_key:
            unkeyed.add(finding_id)
            continue
        lost: list[str] = []
        # A source exposure (-exposure-7): the vulnerability, not one finding, and the source's stream, not one binary.
        vuln_id = vuln_ids.get(str(row.get("vuln_id"))) if row.get("source_stream") else None
        if vuln_id:
            component_ref: str | None = stream_ref(row["source_stream"])
            component_id = None
            source_key = vuln_id
        else:
            component_ref = _ref_of(refs, row.get("component_id"), lost)
            component_id = row.get("component_id") if component_ref else None
        kind = row.get("owner_kind") or "none"
        container_ref = _ref_of(refs, row.get("container_id"), lost)
        owner_ref: str | None
        if kind in ("program", "host"):
            owner_ref = _ref_of(refs, row.get("owner_id"), lost)
        elif kind == "container":
            # The owner is the container: one node, one reference, counted once.
            owner_ref = container_ref
        else:
            owner_ref = ""
        if kind != "none" and (owner_ref is None or container_ref is None):
            kind, owner_ref = "none", ""
        owner_id = row.get("owner_id") if kind in ("program", "host") else None
        container_id = row.get("container_id") if container_ref else None
        key: Key = (source, source_key, component_ref or "", kind, owner_ref or "", container_ref or "")
        for etype in lost:
            degraded[etype] += 1
        if container_ref:
            place = row.get("container") or ""
        elif kind in ("program", "host"):
            place = row.get("owner") or ""
        else:
            place = ""
        name = f"{source_key} on {place}" if place else source_key
        held = exposures.get(key)
        binary = str(row["component_id"]) if vuln_id and row.get("component_id") else None
        if held is None:
            exposures[key] = ExposureRow(
                key=key,
                name=name,
                finding_id=finding_id,
                component_id=str(component_id) if component_id else None,
                container_id=str(container_id) if container_id else None,
                owner_id=str(owner_id) if owner_id else None,
                reach=[row],
                finding_ids=[finding_id],
                component_ids=[binary] if binary else ([str(component_id)] if component_id else []),
                source=bool(vuln_id),
            )
            continue
        held.reach.append(row)
        if finding_id not in held.finding_ids:
            held.finding_ids = sorted({*held.finding_ids, finding_id})
            held.finding_id = held.finding_ids[0]
        if held.source:
            # The binaries of one source, on one runner, under one owner: one exposure by design (-exposure-7).
            if binary and binary not in held.component_ids:
                held.component_ids = sorted({*held.component_ids, binary})
            continue
        # Two reach rows, one key, outside a source exposure: only a degradation can do that, since the reach dedupes on
        # ids (req-fedramp-20x-vdr-reach-1). One exposure, and the loss of precision is counted by type.
        for etype in sorted(set(lost)) or ["unknown"]:
            merged[etype] += 1
    return ExposureSet(exposures=exposures, degraded=degraded, merged=merged, unkeyed_findings=unkeyed)


def exposure_key(row: Any) -> Key:
    """The key of a stored exposure (or evaluation) row, as a tuple in declared order."""
    return tuple(str(getattr(row, f) or "") for f in EXPOSURE_KEY_FIELDS)  # type: ignore[return-value]


def evaluation_key(exposure: Mapping[str, Any], scheme: str) -> dict[str, str]:
    """The natural key of the evaluation of ``exposure`` (a row of `open_exposure_rows`) under ``scheme``: the
    exposure's key fields copied verbatim, plus ``scheme``. What a method puts in its `vdr_evaluation` node."""
    return {**{f: str(exposure[f]) for f in EXPOSURE_KEY_FIELDS}, "scheme": scheme}


def _merged_reach(reach: list[dict[str, Any]]) -> dict[str, Any]:
    """The reach fields of an exposure: one row as it is; for merged rows, a field the rows disagree on is ``None``,
    ``programs`` and ``vex`` are the union, ``binaries`` lists each package carrier once and ``members`` names each row."""
    if not reach:
        return {
            "vuln_id": None,
            "component": None,
            "component_id": None,
            "owner_id": None,
            "owner": None,
            "container_id": None,
            "container": None,
            "host_id": None,
            "host": None,
            "found_on_id": None,
            "found_on": None,
            "no_owner_reason": None,
            "programs": [],
            "vex": [],
            "vex_stream": None,
            "vex_unjoined_reason": None,
            "binaries": [],
            "source_stream": None,
            "source_route": None,
            "source_unknown_reason": None,
            "members": [],
        }
    out: dict[str, Any] = {}
    for name in (
        "vuln_id", "component", "component_id", "owner_id", "owner", "container_id", "container", "host_id", "host",
        "found_on_id", "found_on", "no_owner_reason", "vex_unjoined_reason", "source_route", "source_unknown_reason",
    ):
        values = {r.get(name) for r in reach}
        out[name] = values.pop() if len(values) == 1 else None
    for name in ("vex_stream", "source_stream"):
        streams = {json.dumps(r.get(name), sort_keys=True) for r in reach}
        out[name] = json.loads(streams.pop()) if len(streams) == 1 else None
    binaries: dict[str, dict[str, Any]] = {}  # -exposure-10: the binaries a source exposure stands for, by name
    for r in reach:
        if r.get("binary"):
            binaries.setdefault(str(r["binary"]["id"]), dict(r["binary"]))
    out["binaries"] = sorted(binaries.values(), key=lambda b: (b["name"], b["version"], b["id"]))
    out["members"] = sorted(
        (
            {k: r.get(k) for k in ("finding_id", "component_id", "owner_kind", "owner_id", "container_id", "host_id")}
            for r in reach
        ),
        key=lambda m: tuple(str(v or "") for v in m.values()),
    )
    statements: dict[str, dict[str, Any]] = {}  # req-fedramp-20x-vdr-vex: the union, once each
    for r in reach:
        for statement in r.get("vex") or []:
            statements.setdefault(statement["statement_id"], statement)
    out["vex"] = sorted(statements.values(), key=lambda v: (v["source"], v["source_key"], v["statement_id"]))
    programs: dict[str, dict[str, str]] = {}
    for r in reach:
        for program in r.get("programs") or []:
            programs.setdefault(program["id"], program)
    out["programs"] = [programs[p] for p in sorted(programs)]
    return out


def open_exposure_rows(db_alias: str = "default", *, finding_id: str | None = None) -> list[dict[str, Any]]:
    """Every open exposure, joined with the reach row it stands for, in a stable order.

    One dict per open `vdr_exposure` (only ``finding_id``'s when given):

    - ``exposure_id`` and the six key fields (``finding_source``, ``finding_source_key``, ``component_ref``,
      ``owner_kind``, ``owner_ref``, ``container_ref``), verbatim; pass the row to `evaluation_key` to key an evaluation;
    - ``name``, the exposure's display name, ``opened_at`` (ISO 8601; a method's evaluation counts only if its
      ``evaluated_at`` is at or after it), and ``finding_id``, its finding (by ``EXPOSES_COMPLIANCE_FINDING``);
    - the reach row's ``vuln_id``, ``component``, ``component_id``, ``owner_id``, ``owner``, ``container_id``,
      ``container`` and ``programs`` (the ``{id, name}`` of every program involved, for reading profiles);
    - ``in_reach``: ``False`` when the reach no longer has the exposure (the exposure collector has not yet closed it);
      its reach fields are then ``None`` and ``programs`` empty, and a method gives it its documented default;
    - ``merged``: how many reach rows the exposure stands for (more than 1 when degraded rows share a key, or for a
      source exposure; fields the rows disagree on are ``None`` and ``programs`` is their union);
    - ``source``: True for a source exposure (`-exposure-7`); ``finding_ids``, every finding it stands for (its
      ``finding_id`` is the smallest); ``binaries``, the ``{id, name, version}`` of each package it covers;
      ``source_stream``, ``source_route`` and ``source_unknown_reason`` from the reach rows; and ``members``, the
      ``finding_id``, ``component_id``, ``owner_kind``, ``owner_id``, ``container_id`` and ``host_id`` of each reach
      row it stands for, so a Search that lists reach rows finds each row's exposure.

    ``owner_kind`` and the ids come from the exposure, so a degraded exposure reads as `none` even though its reach
    row named an owner. The method writes one evaluation per row, keyed by `evaluation_key`, with an
    ``EVALUATES_EXPOSURE`` edge to the exposure.
    """
    from .searches.reach import reach_rows

    scope = read_scope.DEFAULT_SCOPE
    held = list(read_scope.node_relation(scope, VdrExposure, db_alias=db_alias).filter(status="open"))
    if not held:
        return []
    findings_of: dict[str, set[str]] = defaultdict(set)
    for x, f in (
        read_scope.edge_relation(scope, db_alias=db_alias)
        .filter(edge_type=EXPOSES_EDGE, from_entity_id__in=[str(e.entity_id) for e in held])
        .values_list("from_entity_id", "to_entity_id")
    ):
        findings_of[str(x)].add(str(f))
    if finding_id is not None:
        held = [e for e in held if str(finding_id) in findings_of.get(str(e.entity_id), set())]
        if not held:
            return []
    if finding_id is None:
        reach = reach_rows({}, db_alias=db_alias)
    else:
        # The finding's exposures, read whole: a source exposure also stands for its other findings' rows.
        wanted = {str(finding_id)} | {f for e in held for f in findings_of.get(str(e.entity_id), ())}
        reach = [r for f in sorted(wanted) for r in reach_rows({"entity_id": f}, db_alias=db_alias)]
    implied = exposure_rows(reach, db_alias=db_alias).exposures
    out: list[dict[str, Any]] = []
    for exposure in held:
        key = exposure_key(exposure)
        found = implied.get(key)
        row: dict[str, Any] = {"exposure_id": str(exposure.entity_id), **dict(zip(EXPOSURE_KEY_FIELDS, key, strict=True))}
        row["name"] = exposure.get_name()
        row["opened_at"] = exposure.opened_at.isoformat() if exposure.opened_at else None
        edged = sorted(findings_of.get(str(exposure.entity_id), ()))
        finding_ids = found.finding_ids if found else edged
        row["finding_id"] = finding_ids[0] if finding_ids else None
        row["finding_ids"] = list(finding_ids)
        row.update(_merged_reach(found.reach if found else []))
        row["in_reach"] = found is not None
        row["merged"] = len(found.reach) if found else 0
        row["source"] = is_source_exposure(exposure.component_ref)
        out.append(row)
    return sorted(out, key=lambda r: (*(r[f] for f in EXPOSURE_KEY_FIELDS), r["exposure_id"]))
