"""The exposure collector: keeps the `vdr_exposure` nodes equal to the reach, run after run.

A derived collector (``req-fedramp-20x-vdr-exposure-collector``). Its input is the grid: it reads the open,
vulnerability-linked findings itself, calls ``reach_rows`` for them, turns each row into an exposure key by reading the
natural keys of the nodes it names (``tap_plugin.fedramp_20x_vdr.exposures``), and compares the result with the exposures
held. In bounded batches, one GRIFT document each (``tap_plugin.fedramp_20x_vdr.chunking``), it writes each new exposure as ``open`` with its edges, each held ``open`` exposure the reach no
longer has as ``closed``, and each held ``closed`` exposure the reach has again as ``open``; a new or reopened exposure
carries ``opened_at`` the run time, after which a method's evaluation of it counts. It sends nothing for an
exposure whose status is already right, so a second run with nothing changed emits nothing.

**It closes only on positive evidence** (``-exposure-collector-6``), because a closed exposure is what an emitter reports
as remediated, unless its finding is ``withdrawn`` (``req-fedramp-20x-vdr-mapping-16``): a status other than ``open``
closes it either way. An exposure is closed only when

- its finding is not in the open linked set, and a direct read of that one finding confirms it (no live finding under the
  key, a status other than ``open``, or no ``CONCERNS_COMPLIANCE_VULNERABILITY`` edge); or
- the reach returned rows for its finding, none of them is this exposure, and a second reach read scoped to that finding
  (``entity_id``) gives the same exposures.

A **source exposure** (``req-fedramp-20x-vdr-exposure-7``) stands for every finding of its source and vulnerability on its
runner, so its evidence is read over those findings: it closes only when no finding in the open linked set has that
source and vulnerability and a direct read finds no open, linked finding that does, or when every such finding has reach
rows, none of them is this exposure, and a second reach read scoped to each finding agrees. A finding that joins a held
source exposure (another binary of its source) gets its ``EXPOSES_COMPLIANCE_FINDING`` edge, and the binary its
``AFFECTS_COMPONENT`` edge, on the next run; an edge already held is not sent again.

**A close that replaces is marked, not left to read as a fix** (``req-fedramp-20x-vdr-supersession``). When an exposure
closes while one of its own findings is still in the open linked set, the exposures the reach has for that finding
replace it: the close carries a ``SUPERSEDED_BY_EXPOSURE`` edge to each, in the same batch, so no reader ever sees the
close without it. An exposure that is open again loses its edges. An exposure closed before the edge existed is judged
from history by the reader (``supersession.judge_from_history``): the collector's actor may not read history
(``grid.read_history``), so it writes no mark for those.

**A close with no fix and no successor is the reader's to tell** (``req-fedramp-20x-vdr-supersession-9``). An exposure
whose finding was deleted, or lost its vulnerability, closes by the first rule above with nothing replacing it. The
collector writes nothing more for it: the reader derives it (``supersession.finding_gone``), so it is never read as
remediated. A finding that moves to another open exposure with no close (``edges_moved``) supersedes nothing either; the
reader finds the exposure it left from the edges' history (``req-fedramp-20x-vdr-supersession-10``).

A finding in the set with no reach row, or a second read that disagrees with the first, means the reads disagree: the run
records ``INCONSISTENT_READ``, fails and submits nothing. A read that raises fails the run likewise. A finding that the
set misses but the direct read finds open and linked closes nothing.

It is the only writer of ``vdr_exposure``, so re-sending a node under its key loses nothing. It calls no outside service,
so it needs no credential and has no network call to bound.

Spec: specs/spec-fedramp-20x-vdr-v0.md (req-fedramp-20x-vdr-exposure-collector, req-fedramp-20x-vdr-exposure).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from tap_cares import NOT_CONFIGURABLE
from tap_cares.collectors import CollectorBase
from tap_grid.gryphon import read_scope
from tap_grid.gryphon.executor import execute_gryphon_raw

from ...chunking import Group, documents
from ...exposures import (
    AFFECTS_EDGE,
    EXPOSES_EDGE,
    EXPOSURE_KEY_FIELDS,
    EXPOSURE_TYPE,
    OWNED_BY_EDGE,
    OWNED_BY_HOST_EDGE,
    RUNS_IN_EDGE,
    ExposureRow,
    Key,
    exposure_key,
    exposure_rows,
    is_source_exposure,
)
from ...models.vdr_exposure import VdrExposure
from ...searches.reach import CONCERNS_EDGE, reach_rows
from ...supersession import SUPERSEDED_EDGE, read_supersession

if TYPE_CHECKING:
    from tap_cares.run_context import CollectionContext

BATCH_SOURCE = "plugins.fedramp_20x_vdr.collectors.vdr_exposures"
DIMENSIONS = {"fedramp.rule": "vdr"}

#: Open findings that concern a vulnerability: the set the reach covers, read apart from it. One row per finding and
#: vulnerability edge; de-duplicated below.
OPEN_LINKED_FINDINGS = (
    "MATCH (f:compliance_core__compliance_finding)"
    "-[:CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core]->"
    "(v:compliance_core__compliance_vulnerability) "
    'WHERE f.data.status = "open" '
    "RETURN f.entity_id AS id, f.data.source AS source, f.data.source_key AS source_key, v.data.vuln_id AS vuln"
)

_SITE_RUN_STARTED = "a1e0"
_SITE_READ_SHAPE = "a1e1"
_SITE_INCONSISTENT_READ = "a1e2"
_SITE_DEGRADED = "a1e3"
_SITE_MERGED = "a1e4"
_SITE_UNKEYED = "a1e5"
_SITE_NOTHING_TO_DO = "a1e6"
_SITE_BATCH_SUBMITTED = "a1e7"


class VdrExposuresCollectorError(RuntimeError):
    """The grid answered in a shape this collector does not understand, or two reads disagreed; the run stops."""


class VdrExposuresCollector(CollectorBase):
    """Keeps one ``vdr_exposure`` per reach row, open while the reach holds it and closed after."""

    # No settings and no secret: its plugin seeds its one configuration (grift/run-configuration.grift.json).
    RUN_CONFIGURATION = NOT_CONFIGURABLE
    # One run at a time (req-tap-cares-runconfig-concurrency-1): overlapping runs would race the same grid writes.
    OVERLAP_WITHIN_CONFIGURATION = False
    OVERLAP_ACROSS_CONFIGURATIONS = False

    db_alias = "default"

    def run(self, ctx: CollectionContext) -> None:
        report = ctx.report
        # A derived run: it reads the grid, not an account, surface or stream of a source system, so it
        # declares no scopes (req-tap-cares-run-conclusion-2). A run that stops raises, and closes
        # failed / error with its diagnostics kept.
        report.declare_no_scopes()
        report.info(_SITE_RUN_STARTED, "RUN_STARTED", "Reading open findings that concern a vulnerability, and their reach.")
        ctx.declare_no_surfaces()

        linked, by_vulnerability = self._open_linked_findings(ctx)  # finding id -> (source, source_key); (source, vuln_id) -> ids
        rows = reach_rows({}, db_alias=self.db_alias)
        implied = exposure_rows(rows, db_alias=self.db_alias)

        rows_by_finding: dict[str, list[dict[str, Any]]] = {}
        for row in rows:
            rows_by_finding.setdefault(str(row["finding_id"]), []).append(row)
        missing_rows = sorted(f for f in linked if f not in rows_by_finding)
        if missing_rows:
            self._inconsistent(
                ctx,
                f"{len(missing_rows)} open linked finding(s) have no reach row; every such finding has at least one, "
                "so the reads disagree and nothing was submitted.",
                len(missing_rows),
            )

        # The exposures the reach implies, for the findings in the set only.
        desired: dict[Key, ExposureRow] = {
            k: x for k, x in implied.exposures.items() if any(f in linked for f in x.finding_ids)
        }
        keyed_findings = {key: fid for fid, key in linked.items()}
        reach_keys_of: dict[str, set[Key]] = {}
        for key, exposure in desired.items():
            for finding_id in exposure.finding_ids:
                reach_keys_of.setdefault(finding_id, set()).add(key)

        held = {exposure_key(x): x for x in read_scope.node_relation(read_scope.DEFAULT_SCOPE, VdrExposure, db_alias=self.db_alias)}

        new = sorted(k for k in desired if k not in held)
        reopen = sorted(k for k, x in held.items() if k in desired and x.status != "open")
        close: list[Key] = []
        confirmed: dict[str, set[Key]] = {}
        direct: dict[tuple[str, str], bool] = {}
        for key, exposure in sorted(held.items()):
            if exposure.status != "open" or key in desired:
                continue
            if is_source_exposure(key[2]):
                if self._source_exposure_left(ctx, key, by_vulnerability, reach_keys_of, confirmed, direct):
                    close.append(key)
                continue
            finding_key = (key[0], key[1])
            finding_id = keyed_findings.get(finding_key)
            if finding_id is None:
                # Not in the open linked set: close only when a direct read of the finding says it left.
                if finding_key not in direct:
                    direct[finding_key] = self._finding_left(finding_key)
                if direct[finding_key]:
                    close.append(key)
                continue
            # In the set, with reach rows, none of them this exposure: a second read scoped to the finding must agree.
            self._confirm(ctx, finding_id, reach_keys_of, confirmed)
            close.append(key)
        top_up, moved = self._top_up(desired, held, set(new))
        # req-fedramp-20x-vdr-supersession: which closes replace, and which marks are stale.
        superseding = self._superseding(close, held, linked, reach_keys_of)
        stale = self._stale_marks(held, set(reopen), superseding)

        self._warn(ctx, implied)
        open_count = len(desired)
        if not new and not reopen and not close and not top_up and not moved and not stale:
            summary = f"No changes: {open_count} open exposure(s) for {len(linked)} open linked finding(s)."
            report.set_summary(summary)
            report.info(_SITE_NOTHING_TO_DO, "NOTHING_TO_DO", summary)
            return

        # Stale marks go first: a close must never commit while an earlier close's mark is still on the exposure, or a
        # fix would read as superseded if the delete then failed. Removed early, the worst a failed run leaves is an
        # exposure with no mark, which a reader judges from history.
        docs = self._stale_documents(stale)
        docs += self._documents(
            desired, held, new, reopen, close, top_up, opened_at=datetime.now(UTC).isoformat(), superseding=superseding
        )
        docs += self._move_documents(moved)
        for document in docs:
            # In order, closes last: a refused batch raises and stops the run, so a failure leaves an exposure open
            # (the worst case) rather than closed (reported remediated). What committed stays; the next run sends the rest.
            ctx.submit_grift(document)
        summary = (
            f"Submitted {len(new)} new exposure(s), closed {len(close)} and reopened {len(reopen)}, and added "
            f"{len(top_up)} edge(s) to held exposures and removed {len(moved)} that moved to another, in {len(docs)} batch(es); {open_count} open exposure(s) for "
            f"{len(linked)} open linked finding(s)."
        )
        if superseding or stale:
            summary += (
                f" Superseded, not remediated: {len(superseding)} of the closed; {len(stale)} mark(s) removed from "
                "exposures that are open."
            )
        report.set_summary(summary)
        for label, value in (
            ("new", len(new)), ("closed", len(close)), ("reopened", len(reopen)), ("edges_added", len(top_up)), ("edges_moved", len(moved)), ("open", open_count),
            ("superseded", len(superseding)), ("superseded_marks_removed", len(stale)),
        ):  # fmt: skip
            report.count(label, value)
        report.info(
            _SITE_BATCH_SUBMITTED,
            "BATCH_SUBMITTED",
            summary,
            message_data={
                "new": len(new),
                "closed": len(close),
                "reopened": len(reopen),
                "edges_added": len(top_up),
                "edges_moved": len(moved),
                "open": open_count,
                "superseded": len(superseding),
                "superseded_marks_removed": len(stale),
                "batches": len(docs),
            },
        )

    # --- reads -------------------------------------------------------------------------------------------------------

    def _open_linked_findings(
        self, ctx: CollectionContext
    ) -> tuple[dict[str, tuple[str, str]], dict[tuple[str, str], set[str]]]:
        """`{finding id: (source, source_key)}`, and `{(source, vuln_id): finding ids}` for the source exposures."""
        envelope = execute_gryphon_raw(OPEN_LINKED_FINDINGS, {})
        rows = envelope.get("rows")
        if rows is None and envelope.get("nodes") == [] and envelope.get("edges") == []:
            rows = []  # a query that matches nothing returns the bare empty envelope (observed 2026-10-19)
        if not isinstance(rows, list):
            ctx.report.error(
                _SITE_READ_SHAPE,
                "READ_SHAPE",
                "The Gryphon read did not return a list of rows.",
                message_data={"keys": sorted(envelope)},
            )
            raise VdrExposuresCollectorError("The Gryphon read did not return rows.")
        out: dict[str, tuple[str, str]] = {}
        by_vulnerability: dict[tuple[str, str], set[str]] = {}
        for row in rows:
            if row.get("id"):
                out[str(row["id"])] = (str(row.get("source") or ""), str(row.get("source_key") or ""))
                if row.get("vuln"):
                    by_vulnerability.setdefault((str(row.get("source") or ""), str(row["vuln"])), set()).add(str(row["id"]))
        return out, by_vulnerability

    def _confirm(
        self,
        ctx: CollectionContext,
        finding_id: str,
        reach_keys_of: dict[str, set[Key]],
        confirmed: dict[str, set[Key]],
    ) -> set[Key]:
        """The second read: the keys a reach scoped to the finding gives, which must equal the first read's."""
        if finding_id not in confirmed:
            again = exposure_rows(reach_rows({"entity_id": finding_id}, db_alias=self.db_alias), db_alias=self.db_alias)
            confirmed[finding_id] = {k for k, x in again.exposures.items() if finding_id in x.finding_ids}
        if confirmed[finding_id] != reach_keys_of.get(finding_id, set()):
            self._inconsistent(
                ctx, "A second reach read scoped to one finding disagrees with the first; nothing was submitted.", 1
            )
        return confirmed[finding_id]

    def _source_exposure_left(
        self,
        ctx: CollectionContext,
        key: Key,
        by_vulnerability: dict[tuple[str, str], set[str]],
        reach_keys_of: dict[str, set[Key]],
        confirmed: dict[str, set[Key]],
        direct: dict[tuple[str, str], bool],
    ) -> bool:
        """Whether a held open source exposure the first read does not have may close (``-exposure-collector-6``).

        Its findings are every open linked finding of its source and vulnerability. None in the set: close only when a
        direct read finds no open finding of that source linked to that vulnerability. Some in the set: each has reach
        rows (checked for the whole set before this), none of them is this exposure, and a second read scoped to each
        must agree.
        """
        source, vuln_id = key[0], key[1]
        candidates = sorted(by_vulnerability.get((source, vuln_id), ()))
        if not candidates:
            marker = (source, "\x00vuln:" + vuln_id)
            if marker not in direct:
                direct[marker] = self._vulnerability_left(source, vuln_id)
            return direct[marker]
        for finding_id in candidates:
            self._confirm(ctx, finding_id, reach_keys_of, confirmed)
        return True

    def _vulnerability_left(self, source: str, vuln_id: str) -> bool:
        """The direct read for a source exposure: True only when no live open finding of ``source`` concerns a
        vulnerability whose ``vuln_id`` is ``vuln_id``."""
        from tap_plugin.compliance_core.models.compliance_finding import ComplianceFinding
        from tap_plugin.compliance_core.models.compliance_vulnerability import ComplianceVulnerability

        scope = read_scope.DEFAULT_SCOPE
        vulns = [
            str(v)
            for v in read_scope.node_relation(scope, ComplianceVulnerability, db_alias=self.db_alias)
            .filter(vuln_id=vuln_id)
            .values_list("entity_id", flat=True)
        ]
        if not vulns:
            return True
        concerning = sorted(
            {
                str(f)
                for f in read_scope.edge_relation(scope, db_alias=self.db_alias)
                .filter(edge_type=CONCERNS_EDGE, to_entity_id__in=vulns)
                .values_list("from_entity_id", flat=True)
            }
        )
        if not concerning:
            return True
        still = (
            read_scope.node_relation(scope, ComplianceFinding, db_alias=self.db_alias)
            .filter(entity_id__in=concerning, source=source, status="open")
            .exists()
        )
        return not still

    def _top_up(
        self, desired: dict[Key, ExposureRow], held: dict[Key, Any], new: set[Key]
    ) -> tuple[list[tuple[str, str, str]], list[tuple[str, str, str]]]:
        """``(added, moved)``, each ``(exposure id, edge type, target id)``.

        ``added``: each finding or binary edge a held exposure the reach still has lacks (a source exposure gains a
        finding or a binary when another binary of its source is found on its runner). ``moved``: each finding or binary
        edge a held exposure the reach still has holds to a finding or binary that is no longer its own and is now
        another open exposure's (a binary whose source stopped being known), so no finding is counted in two open
        exposures. An edge to a finding that left the reach altogether is kept, as history.
        """
        wanted: dict[str, set[tuple[str, str]]] = {}
        for key, exposure in desired.items():
            if key in new or key not in held:
                continue
            edges = {(EXPOSES_EDGE, f) for f in exposure.finding_ids} | {(AFFECTS_EDGE, c) for c in exposure.component_ids}
            wanted[str(held[key].entity_id)] = edges
        if not wanted:
            return [], []
        have: set[tuple[str, str, str]] = {
            (str(x), edge_type, str(target))
            for x, edge_type, target in read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias=self.db_alias)
            .filter(edge_type__in=[EXPOSES_EDGE, AFFECTS_EDGE], from_entity_id__in=sorted(wanted))
            .values_list("from_entity_id", "edge_type", "to_entity_id")
        }
        added = sorted(
            (x, edge_type, target)
            for x, edges in wanted.items()
            for edge_type, target in edges
            if (x, edge_type, target) not in have
        )
        owners: dict[tuple[str, str], int] = {}
        for exposure in desired.values():
            for target in {(EXPOSES_EDGE, f) for f in exposure.finding_ids} | {(AFFECTS_EDGE, c) for c in exposure.component_ids}:
                owners[target] = owners.get(target, 0) + 1
        moved = sorted(
            (x, edge_type, target)
            for x, edge_type, target in have
            if (edge_type, target) not in wanted[x] and owners.get((edge_type, target), 0) > 0
        )
        return added, moved

    def _superseding(
        self,
        close: list[Key],
        held: dict[Key, Any],
        linked: dict[str, tuple[str, str]],
        reach_keys_of: dict[str, set[Key]],
    ) -> dict[Key, list[Key]]:
        """``{closing key: the keys that replace it}``, for each close that replaces (``-supersession-1``).

        A closing exposure's own findings are the ones it has an ``EXPOSES_COMPLIANCE_FINDING`` edge to. For each that is
        still in the open linked set, the reach's exposures for it replace this one: they are open once this run's
        openings have committed, which is before any close is sent. A close whose own findings all left the set has
        none, and reads as remediated, as withdrawn, or as closed with its finding gone (``supersession.finding_gone``).
        """
        if not close:
            return {}
        ids = {str(held[key].entity_id): key for key in close}
        own: dict[Key, set[str]] = {}
        for exposure, finding in (
            read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias=self.db_alias)
            .filter(edge_type=EXPOSES_EDGE, from_entity_id__in=sorted(ids))
            .values_list("from_entity_id", "to_entity_id")
        ):
            own.setdefault(ids[str(exposure)], set()).add(str(finding))
        out: dict[Key, list[Key]] = {}
        for key in close:
            successors = {k for f in own.get(key, ()) if f in linked for k in reach_keys_of.get(f, ())} - {key}
            if successors:
                out[key] = sorted(successors)
        return out

    def _stale_marks(
        self, held: dict[Key, Any], reopen: set[Key], superseding: dict[Key, list[Key]]
    ) -> list[tuple[str, str]]:
        """``(from, to)`` of every ``SUPERSEDED_BY_EXPOSURE`` edge that describes an earlier close of an exposure that is
        open now, or reopens in this run. An open exposure is not superseded, and its next close is judged afresh
        (``-supersession-4``).

        An exposure that is open and closes in this run is included: a mark left on it (a run that reopened it and failed
        before this delete) would make a fix read as superseded. Only the marks this run's close writes itself are kept:
        those to a held successor it names.
        """
        marks = read_supersession(db_alias=self.db_alias).successors
        if not marks:
            return []
        out: list[tuple[str, str]] = []
        for key, exposure in held.items():
            old = str(exposure.entity_id)
            if old not in marks or not (exposure.status == "open" or key in reopen):
                continue
            keep = {str(held[k].entity_id) for k in superseding.get(key, ()) if k in held}
            out.extend((old, new) for new in marks[old] if new not in keep)
        return sorted(out)

    def _stale_documents(self, stale: list[tuple[str, str]]) -> list[dict[str, Any]]:
        """The marks removed from open exposures, before every other write, in batches of at most ``CHUNK_ROWS``."""
        from tap_grid.grift.upgrade import build_header

        from ...chunking import CHUNK_ROWS

        docs: list[dict[str, Any]] = []
        for start in range(0, len(stale), CHUNK_ROWS):
            part = stale[start : start + CHUNK_ROWS]
            title = f"FedRAMP 20x VDR exposures ({len(part)} superseded mark(s) removed)"
            batch = {
                "batch_entity": {"entity_id": str(uuid.uuid4()), "entity_type": "batch", "name": title, "dimensions": {}},
                "batch_node": {
                    "source": BATCH_SOURCE,
                    "name": title,
                    "description": "SUPERSEDED_BY_EXPOSURE edges of exposures that are open again, removed: an open "
                    "exposure is not superseded.",
                    "description_json": {"format": "tap.fedramp_20x_vdr.exposures-v0", "data": {"superseded_marks_removed": len(part)}},
                },
                "nodes": [],
                "edges": [],
                "deletes": {
                    "on_missing": "warn",
                    "on_tombstoned": "ignore",
                    "nodes": [],
                    "edges": [
                        {
                            "edge_type": SUPERSEDED_EDGE,
                            "from": {"entity_id": old},
                            "to": {"entity_id": new},
                            "reason": "the exposure is open again, so it is not superseded",
                        }
                        for old, new in part
                    ],
                },
            }
            document: dict[str, Any] = {"_reserved": {}, "batches": [batch]}
            document["metadata"] = build_header(document)
            docs.append(document)
        return docs

    def _move_documents(self, moved: list[tuple[str, str, str]]) -> list[dict[str, Any]]:
        """The moved edges' deletes, after every other write, in batches of at most ``CHUNK_ROWS`` (the chunked-write bound)."""
        from ...chunking import CHUNK_ROWS
        from tap_grid.grift.upgrade import build_header

        out: list[dict[str, Any]] = []
        for start in range(0, len(moved), CHUNK_ROWS):
            part = moved[start : start + CHUNK_ROWS]
            title = f"FedRAMP 20x VDR exposures ({len(part)} edge(s) moved to another exposure)"
            batch = {
                "batch_entity": {"entity_id": str(uuid.uuid4()), "entity_type": "batch", "name": title, "dimensions": {}},
                "batch_node": {
                    "source": BATCH_SOURCE,
                    "name": title,
                    "description": "Finding and binary edges of held exposures whose finding or binary now belongs to "
                    "another open exposure, removed so it is counted once.",
                    "description_json": {"format": "tap.fedramp_20x_vdr.exposures-v0", "data": {"edges_moved": len(part)}},
                },
                "nodes": [],
                "edges": [],
                "deletes": {
                    "on_missing": "warn",
                    "on_tombstoned": "ignore",
                    "nodes": [],
                    "edges": [
                        {
                            "edge_type": edge_type,
                            "from": {"entity_id": x},
                            "to": {"entity_id": target},
                            "reason": "the finding or binary now belongs to another open exposure",
                        }
                        for x, edge_type, target in part
                    ],
                },
            }
            document: dict[str, Any] = {"_reserved": {}, "batches": [batch]}
            document["metadata"] = build_header(document)
            out.append(document)
        return out

    def _finding_left(self, finding_key: tuple[str, str]) -> bool:
        """The direct read: True only when no live finding has the key, or it is not open, or it concerns no vulnerability."""
        from tap_plugin.compliance_core.models.compliance_finding import ComplianceFinding

        scope = read_scope.DEFAULT_SCOPE
        found = list(
            read_scope.node_relation(scope, ComplianceFinding, db_alias=self.db_alias)
            .filter(source=finding_key[0], source_key=finding_key[1])
            .values_list("entity_id", "status")
        )
        if not found:
            return True  # tombstoned, or gone
        for entity_id, status in found:
            if status != "open":
                continue
            if (
                read_scope.edge_relation(scope, db_alias=self.db_alias)
                .filter(edge_type=CONCERNS_EDGE, from_entity_id=entity_id)
                .exists()
            ):
                return False  # still open and linked: the set read missed it, so nothing closes
        return True

    def _inconsistent(self, ctx: CollectionContext, message: str, count: int) -> None:
        ctx.report.error(_SITE_INCONSISTENT_READ, "INCONSISTENT_READ", message, message_data={"count": count})
        raise VdrExposuresCollectorError("The reads are inconsistent; nothing was submitted.")

    def _warn(self, ctx: CollectionContext, implied: Any) -> None:
        if implied.degraded:
            by_type = ", ".join(f"{n} to {t}" for t, n in sorted(implied.degraded.items()))
            ctx.report.warn(
                _SITE_DEGRADED,
                "UNREFERENCEABLE_NODES",
                f"{sum(implied.degraded.values())} reference(s) could not be made, because the type declares no natural "
                f"key or the node's key has a hole ({by_type}); those rows were kept with the reference empty, an owner "
                "or container then reading as none (req-fedramp-20x-vdr-exposure-4).",
                message_data={"by_type": dict(sorted(implied.degraded.items()))},
            )
        if implied.merged:
            by_type = ", ".join(f"{n} because of {t}" for t, n in sorted(implied.merged.items()))
            ctx.report.warn(
                _SITE_MERGED,
                "DEGRADED_ROWS_MERGED",
                f"{sum(implied.merged.values())} reach row(s) degraded to the key of another row of the same finding and "
                f"were kept as one exposure ({by_type}); declaring the type's natural key in the plugin that owns it "
                "removes the loss.",
                message_data={"by_type": dict(sorted(implied.merged.items()))},
            )
        if implied.unkeyed_findings:
            ctx.report.warn(
                _SITE_UNKEYED,
                "UNKEYED_FINDINGS",
                f"{len(implied.unkeyed_findings)} finding(s) have no source or source_key, so no exposure can name them; "
                "they were skipped, not defaulted.",
                message_data={"count": len(implied.unkeyed_findings)},
            )

    # --- the batch ---------------------------------------------------------------------------------------------------

    @staticmethod
    def _node(ref: str, fields: dict[str, str], status: str, name: str, opened_at: str) -> dict[str, Any]:
        return {
            "entity": {"ref": ref, "entity_type": EXPOSURE_TYPE, "name": name, "dimensions": dict(DIMENSIONS)},
            "node": {**fields, "status": status, "name": name, "opened_at": opened_at},
        }

    @staticmethod
    def _edge(ref: str, from_ref: str, edge_type: str, to_id: str, *, from_id: str | None = None) -> dict[str, Any]:
        source = {"from_entity_id": from_id} if from_id else {"from_ref": from_ref}
        return {
            "entity": {"ref": ref, "entity_type": "edge", "name": edge_type, "dimensions": dict(DIMENSIONS)},
            "edge": {**source, "to_entity_id": to_id, "edge_type": edge_type, "properties": {}},
        }

    @staticmethod
    def _superseded_edge(ref: str, from_ref: str, successor: Key) -> dict[str, Any]:
        """A closing exposure's ``SUPERSEDED_BY_EXPOSURE`` edge to the exposure ``successor`` keys, named by natural key."""
        to_key = {"entity_type": EXPOSURE_TYPE, "key": dict(zip(EXPOSURE_KEY_FIELDS, successor, strict=True))}
        return {
            "entity": {"ref": ref, "entity_type": "edge", "name": SUPERSEDED_EDGE, "dimensions": dict(DIMENSIONS)},
            "edge": {"from_ref": from_ref, "to_key": to_key, "edge_type": SUPERSEDED_EDGE, "properties": {}},
        }

    def _documents(
        self,
        desired: dict[Key, ExposureRow],
        held: dict[Key, Any],
        new: list[Key],
        reopen: list[Key],
        close: list[Key],
        top_up: list[tuple[str, str, str]],
        *,
        opened_at: str,
        superseding: dict[Key, list[Key]] | None = None,
    ) -> list[dict[str, Any]]:
        """The run's writes as bounded batches, one document each: new exposures, then reopened, then closed, with no batch
        holding both a close and an opening, so a close is written only after every opening has committed.

        A new exposure and a reopened one carry ``opened_at`` the run time; a closed one keeps its own. A new exposure and
        its edges are one group, so they always land together. So are a close and its ``SUPERSEDED_BY_EXPOSURE`` edges
        (``superseding``): each names its successor by natural key, which resolves because every opening has committed.
        """
        superseding = superseding or {}
        opening: list[Group] = []  # new and reopened exposures
        closing: list[Group] = []  # closed exposures: their own batches, after every opening one has committed
        for index, key in enumerate(new):
            exposure = desired[key]
            ref = f"exposure-{index}"
            # One edge to each finding and each component: a source exposure names every finding and binary (-exposure-3).
            edges = [
                self._edge(f"exposes-{index}-{n}", ref, EXPOSES_EDGE, finding)
                for n, finding in enumerate(exposure.finding_ids)
            ]
            edges += [
                self._edge(f"affects-{index}-{n}", ref, AFFECTS_EDGE, component)
                for n, component in enumerate(exposure.component_ids)
            ]
            if exposure.container_id:
                edges.append(self._edge(f"runs-in-{index}", ref, RUNS_IN_EDGE, exposure.container_id))
            if exposure.key[3] == "program" and exposure.owner_id:
                edges.append(self._edge(f"owned-by-{index}", ref, OWNED_BY_EDGE, exposure.owner_id))
            elif exposure.key[3] == "host" and exposure.owner_id:
                edges.append(self._edge(f"owned-by-host-{index}", ref, OWNED_BY_HOST_EDGE, exposure.owner_id))
            opening.append(([self._node(ref, exposure.fields, "open", exposure.name, opened_at)], edges))
        # A status change re-sends the node under its key with every field it holds; its edges are kept as they are.
        for prefix, keys, status in (("reopen", reopen, "open"), ("close", close, "closed")):
            for index, key in enumerate(keys):
                row = held[key]
                fields = dict(zip(EXPOSURE_KEY_FIELDS, key, strict=True))
                when = opened_at if status == "open" else row.opened_at.isoformat()
                section = opening if status == "open" else closing
                marks = [
                    self._superseded_edge(f"superseded-{index}-{n}", f"{prefix}-{index}", successor)
                    for n, successor in enumerate(superseding.get(key, ()) if status == "closed" else ())
                ]
                section.append(([self._node(f"{prefix}-{index}", fields, status, row.name or row.finding_source_key, when)], marks))
        # An edge a held exposure lacks names it by id; each is a group alone, with the openings.
        for index, (exposure_id, edge_type, target) in enumerate(top_up):
            opening.append(([], [self._edge(f"top-up-{index}", "", edge_type, target, from_id=exposure_id)]))
        counts = {"new": len(new), "closed": len(close), "reopened": len(reopen)}
        return documents([opening, closing], lambda nodes, edges, part, parts: self._batch(nodes, edges, part, parts, counts))

    @staticmethod
    def _batch(nodes: list[dict[str, Any]], edges: list[dict[str, Any]], part: int, parts: int, counts: dict[str, int]) -> dict[str, Any]:
        part_text = f", part {part} of {parts}" if parts > 1 else ""
        title = (
            f"FedRAMP 20x VDR exposures ({counts['new']} new, {counts['closed']} closed, {counts['reopened']} reopened"
            f"{part_text})"
        )
        return {
            "batch_entity": {"entity_id": str(uuid.uuid4()), "entity_type": "batch", "name": title, "dimensions": {}},
            "batch_node": {
                "source": BATCH_SOURCE,
                "name": title,
                "description": "The exposures the reach implies: each new one open with its edges, each one the "
                "reach no longer has closed, each returned one reopened. A large run is written in several batches, "
                "closes last.",
                "description_json": {
                    "format": "tap.fedramp_20x_vdr.exposures-v0",
                    "data": {**counts, "part": part, "parts": parts, "nodes": len(nodes), "edges": len(edges)},
                },
            },
            "nodes": nodes,
            "edges": edges,
        }
