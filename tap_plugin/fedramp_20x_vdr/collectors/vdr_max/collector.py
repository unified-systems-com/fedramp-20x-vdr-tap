"""The VDR-max collector: an all-null evaluation of scheme ``max`` for every open exposure.

The on-board method (``req-fedramp-20x-vdr-method``, ``req-fedramp-20x-vdr-collector``): the worst case every other method
is compared with. A derived collector. Its input is the grid, not an outside system: it reads the open exposures (kept
equal to the reach by the ``vdr_exposures`` collector, which the instance schedules first) and the evaluations of scheme
``max`` that already exist, and submits bounded GRIFT batches, one document each (``chunking``), holding an evaluation, with every factor unset, for each open
exposure that has none. An unset factor reads as the worst case in every Search (``req-fedramp-20x-vdr-effective``).

What it will not do is as much the contract as what it does. Unlike other methods it never re-sends an existing ``max``
evaluation, because a person may set a factor on it with evidence and a GRIFT node re-sent under an existing key
overwrites the fields a person set; it never deletes an evaluation; an evaluation of a closed exposure is left as it is;
and an evaluation of another scheme is not its business.

The collector reads the grid through Gryphon (``execute_gryphon_raw``), which is the one sanctioned read path, and
writes through ``submit_grift``, which is the one sanctioned write path. It calls no outside service, so there is no
network call to bound with a ceiling and no credential to resolve.

Spec: specs/spec-fedramp-20x-vdr-v0.md (req-fedramp-20x-vdr-collector).
"""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING, Any

from tap_cares import NOT_CONFIGURABLE
from tap_cares.collectors import CollectorBase
from tap_grid.gryphon.executor import execute_gryphon_raw

from ...chunking import Group, documents

if TYPE_CHECKING:
    from tap_cares.run_context import CollectionContext

EXPOSURE_TYPE = "fedramp_20x_vdr__vdr_exposure"
EVALUATION_TYPE = "fedramp_20x_vdr__vdr_evaluation"
EVALUATES_EDGE = "EVALUATES_EXPOSURE__fedramp_20x_vdr"
#: The exposure's key, which an evaluation copies verbatim before its scheme (req-fedramp-20x-vdr-evaluation-1).
KEY_FIELDS: tuple[str, ...] = (
    "finding_source",
    "finding_source_key",
    "component_ref",
    "owner_kind",
    "owner_ref",
    "container_ref",
)
BATCH_SOURCE = "plugins.fedramp_20x_vdr.collectors.vdr_max"

#: The scheme this collector writes and reads (`req-fedramp-20x-vdr-collector-8`). An evaluation of any other scheme
#: is another algorithm's and is never counted, reconnected or touched (`-9`).
SCHEME = "max"
DIMENSIONS = {"fedramp.rule": "vdr", "vdr.scheme": SCHEME}

def _returns(alias: str) -> str:
    return "RETURN " + ", ".join(f"{alias}.data.{f} AS {f}" for f in KEY_FIELDS)


#: The open exposures: the set this method evaluates (req-fedramp-20x-vdr-collector-1). A closed exposure gets none.
OPEN_EXPOSURES = 'MATCH (x:fedramp_20x_vdr__vdr_exposure) WHERE x.data.status = "open" ' + _returns("x")

#: Every `max` evaluation on the grid, whatever its factors say: a person's evaluation is never touched, and an
#: evaluation of another scheme is not this collector's to count.
EXISTING_EVALUATIONS = 'MATCH (e:fedramp_20x_vdr__vdr_evaluation) WHERE e.data.scheme = "max" ' + _returns("e")

#: The evaluations that already have their edge to an exposure. Every Search this plugin ships
#: traverses that edge, so an evaluation without it is invisible to them.
CONNECTED_EVALUATIONS = (
    "MATCH (e:fedramp_20x_vdr__vdr_evaluation)-[:EVALUATES_EXPOSURE__fedramp_20x_vdr]->"
    "(x:fedramp_20x_vdr__vdr_exposure) "
    'WHERE e.data.scheme = "max" ' + _returns("e")
)

_SITE_RUN_STARTED = "700d"
_SITE_UNKEYED_EXPOSURES = "8229"
_SITE_NOTHING_TO_DO = "15e7"
_SITE_BATCH_SUBMITTED = "d359"
_SITE_READ_SHAPE = "c39d"
_SITE_INCONSISTENT_READ = "b434"

Key = tuple[str, ...]


class VdrMaxCollectorError(RuntimeError):
    """The grid answered in a shape this collector does not understand; the run stops."""


class VdrMaxCollector(CollectorBase):
    """Gives every open exposure an evaluation of scheme ``max`` with every factor unset."""

    # No settings and no secret: its plugin seeds its one configuration (grift/run-configuration.grift.json).
    RUN_CONFIGURATION = NOT_CONFIGURABLE
    # One run at a time (req-tap-cares-runconfig-concurrency-1): overlapping runs would race the same
    # grid writes. Across configurations is moot with one configuration, and declared all the same.
    OVERLAP_WITHIN_CONFIGURATION = False
    OVERLAP_ACROSS_CONFIGURATIONS = False

    def run(self, ctx: CollectionContext) -> None:
        report = ctx.report
        # A derived run: it reads the grid, not an account, surface or stream of a source system, so it
        # declares no scopes (req-tap-cares-run-conclusion-2). A run that stops raises, and closes
        # failed / error with its diagnostics kept (req-fedramp-20x-vdr-collector-10).
        report.declare_no_scopes()
        report.info(_SITE_RUN_STARTED, "RUN_STARTED", "Reading open exposures.")
        # The run reads the grid, not a listing surface in a source system, so there is no
        # completeness to claim; say so on the record rather than leave it silent.
        ctx.declare_no_surfaces()

        exposures, unkeyed = self._read_keys(ctx, OPEN_EXPOSURES)
        # The existing set is read last, directly before the batch is built and submitted, to keep
        # the window as short as it can be. It cannot be closed: a GRIFT node under an existing key
        # REPLACES the row (pinned by tests/test_vdr_evaluation.py), so an evaluation a person wrote
        # between this read and the submit would be blanked. The window is milliseconds, the collector
        # is the step-0 bootstrap, and the old values stay in the node's history.
        connected, _ = self._read_keys(ctx, CONNECTED_EVALUATIONS)
        existing, _ = self._read_keys(ctx, EXISTING_EVALUATIONS)
        if connected - existing:
            # Every connected evaluation is an evaluation, so the connected set can never hold a key
            # the existing set lacks. If it does, one of the two reads was wrong (an empty or partial
            # answer taken for the whole), and sending identity-only nodes on that basis would blank
            # evaluations people wrote. Stop; submit nothing.
            report.error(
                _SITE_INCONSISTENT_READ,
                "INCONSISTENT_READ",
                f"{len(connected - existing)} connected evaluation(s) are missing from the existing set; "
                "the reads disagree, so nothing was submitted.",
                message_data={"count": len(connected - existing)},
            )
            raise VdrMaxCollectorError("The evaluation reads are inconsistent; nothing was submitted.")

        if unkeyed:
            report.warn(
                _SITE_UNKEYED_EXPOSURES,
                "UNKEYED_EXPOSURES",
                f"{unkeyed} open exposure(s) have no finding source, source_key or owner_kind, so no evaluation can "
                "name them; they were skipped, not defaulted.",
                message_data={"count": unkeyed},
            )

        missing = sorted(exposures - existing)
        # An evaluation that exists but has no edge to its exposure (a partial import, a person's write
        # that skipped it) is reconnected with the edge alone: the node is not re-emitted, so nothing
        # a person set on it can be touched (req-fedramp-20x-vdr-collector-6). Only open exposures are
        # reconnected, because those are the ones known to exist for the edge to land on.
        unconnected = sorted((existing - connected) & exposures)
        skipped = f"; {unkeyed} skipped for want of a key." if unkeyed else "."
        if not missing and not unconnected:
            summary = f"No new evaluations: {len(exposures)} open exposure(s), all already evaluated{skipped}"
            report.set_summary(summary)
            report.info(_SITE_NOTHING_TO_DO, "NOTHING_TO_DO", summary)
            return

        docs = self._documents(missing, unconnected)
        for document in docs:
            # In order; a refused batch raises and stops the run. What committed stays, and the next run sends the rest.
            ctx.submit_grift(document)
        summary = (
            f"Submitted {len(missing)} new evaluation(s) and reconnected {len(unconnected)} for "
            f"{len(exposures)} open exposure(s) in {len(docs)} batch(es){skipped}"
        )
        report.set_summary(summary)
        report.count("new_evaluations", len(missing))
        report.count("reconnected", len(unconnected))
        report.info(
            _SITE_BATCH_SUBMITTED,
            "BATCH_SUBMITTED",
            summary,
            message_data={
                "new_evaluations": len(missing),
                "reconnected": len(unconnected),
                "open_exposures": len(exposures),
                "batches": len(docs),
            },
        )

    def _read_keys(self, ctx: CollectionContext, query: str) -> tuple[set[Key], int]:
        """Run a Gryphon query that returns exposure-key rows; split off the ones with no usable key."""
        envelope = execute_gryphon_raw(query, {})
        rows = envelope.get("rows")
        if rows is None and envelope.get("nodes") == [] and envelope.get("edges") == []:
            # Observed 2026-10-19: a query that matches nothing returns the bare empty envelope with
            # no "rows" key at all. That is an answer (zero rows), not a malformed reply.
            rows = []
        if not isinstance(rows, list):
            ctx.report.error(
                _SITE_READ_SHAPE,
                "READ_SHAPE",
                "The Gryphon read did not return a list of rows.",
                message_data={"keys": sorted(envelope)},
            )
            raise VdrMaxCollectorError("The Gryphon read did not return rows.")
        keys: set[Key] = set()
        unkeyed = 0
        for row in rows:
            key = tuple("" if row.get(f) is None else str(row.get(f)) for f in KEY_FIELDS)
            # The finding's identity and the owner kind are never empty on an exposure; the references may be ("").
            if not key[0] or not key[1] or not key[3]:
                unkeyed += 1
                continue
            keys.add(key)
        return keys, unkeyed

    @classmethod
    def _documents(cls, missing: list[Key], unconnected: list[Key]) -> list[dict[str, Any]]:
        """Bounded batches, one document each: an evaluation per open exposure without one, each with the edge that names
        its exposure (one group, so they land together).

        An evaluation that exists but has no edge gets the edge alone, naming both ends by natural
        key; its node is not in the batch.
        """
        groups: list[Group] = []
        for index, key in enumerate(unconnected):
            fields = dict(zip(KEY_FIELDS, key, strict=True))
            groups.append(
                (
                    [],
                    [
                        {
                            "entity": {
                                "ref": f"reconnects-{index}",
                                "entity_type": "edge",
                                "name": EVALUATES_EDGE,
                                "dimensions": dict(DIMENSIONS),
                            },
                            "edge": {
                                "from_key": {"entity_type": EVALUATION_TYPE, "key": {**fields, "scheme": SCHEME}},
                                "to_key": {"entity_type": EXPOSURE_TYPE, "key": fields},
                                "edge_type": EVALUATES_EDGE,
                                "properties": {},
                            },
                        }
                    ],
                )
            )
        for index, key in enumerate(missing):
            fields = dict(zip(KEY_FIELDS, key, strict=True))
            ref = f"evaluation-{index}"
            node = {
                "entity": {
                    "ref": ref,
                    "entity_type": EVALUATION_TYPE,
                    "name": f"VDR {fields['finding_source_key']}",
                    "dimensions": dict(DIMENSIONS),
                },
                # Only the identity. Every factor, the evaluator, the time and the rationale are
                # left out so they stay null: unobserved, which every Search reads as the worst case.
                "node": {**fields, "scheme": SCHEME},
            }
            edge = {
                "entity": {
                    "ref": f"evaluates-{index}",
                    "entity_type": "edge",
                    "name": EVALUATES_EDGE,
                    "dimensions": dict(DIMENSIONS),
                },
                "edge": {
                    "from_ref": ref,
                    "to_key": {"entity_type": EXPOSURE_TYPE, "key": fields},
                    "edge_type": EVALUATES_EDGE,
                    "properties": {},
                },
            }
            groups.append(([node], [edge]))
        counts = {"new_evaluations": len(missing), "reconnected": len(unconnected)}
        # Format "1" header on each document: core refuses format "0" documents from 0.5.0.
        return documents([groups], lambda nodes, edges, part, parts: cls._batch(nodes, edges, part, parts, counts))

    @staticmethod
    def _batch(nodes: list[dict[str, Any]], edges: list[dict[str, Any]], part: int, parts: int, counts: dict[str, int]) -> dict[str, Any]:
        part_text = f", part {part} of {parts}" if parts > 1 else ""
        title = f"FedRAMP 20x VDR max evaluations ({counts['new_evaluations']} new, {counts['reconnected']} reconnected{part_text})"
        return {
            "batch_entity": {"entity_id": str(uuid.uuid4()), "entity_type": "batch", "name": title, "dimensions": {}},
            "batch_node": {
                "source": BATCH_SOURCE,
                "name": title,
                "description": "An evaluation of scheme max with every factor unset for each open "
                "exposure that has none, and the missing edge for an evaluation that exists without one. A large run "
                "is written in several batches.",
                "description_json": {
                    "format": "tap.fedramp_20x_vdr.collection-v0",
                    "data": {**counts, "part": part, "parts": parts, "nodes": len(nodes), "edges": len(edges)},
                },
            },
            "nodes": nodes,
            "edges": edges,
        }
